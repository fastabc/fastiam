"""Offline, fixture-repository and fresh-cache consumer tool checks."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import candidate
import inventory

BASE=candidate.BASE
VERSION="v0.2.0-testrelease"
HASH="h1:"+"A"*43+"="


def hash1(files):
    lines="".join(hashlib.sha256(data).hexdigest()+"  "+name+"\n" for name,data in sorted(files.items()))
    return "h1:"+base64.b64encode(hashlib.sha256(lines.encode()).digest()).decode()


class CandidateTest(unittest.TestCase):
    def test_published_origin_exact_commit_and_real_checksums(self):
        path=BASE
        version="v0.2.0"
        commit="a"*40
        info={"Path":path,"Version":version,"Sum":HASH,"GoModSum":HASH,"Origin":{"Hash":commit}}
        candidate.assert_published_origin(info,path,version,commit,proxy_result=info)
        for bad in ({**info,"Origin":{"Hash":"b"*40}},{**info,"Sum":""},{**info,"Version":"v0.3.0"}):
            with self.assertRaisesRegex(ValueError,"origin or checksum"):
                candidate.assert_published_origin(bad,path,version,commit)
        different={**info,"GoModSum":"h1:"+"B"*43+"="}
        with self.assertRaisesRegex(ValueError,"proxy/direct checksum mismatch"):
            candidate.assert_published_origin(info,path,version,commit,proxy_result=different)
        with self.assertRaisesRegex(ValueError,"origin or checksum"):
            candidate.assert_published_origin(info,path,version,commit,proxy_result={**info,"Sum":"h1:bad"})

    def test_published_all_reads_root_tag_inventory_not_head(self):
        records={".":{"path":BASE,"role":"sdk","requires":{}},
                 "coord/redis":{"path":BASE+"/coord/redis","role":"sdk","requires":{BASE:"v0.2.0"}}}
        with patch.object(candidate,"go_path",return_value="go"), \
                patch.object(inventory,"resolve_ref",return_value="a"*40) as resolve, \
                patch.object(inventory,"records",return_value=records) as discover, \
                patch.object(candidate,"published") as published:
            candidate.main(["--target","all","--version","v0.2.0","--published"],Path.cwd())
        self.assertEqual(resolve.call_args.args[1],"refs/tags/v0.2.0")
        self.assertEqual(discover.call_args.kwargs["ref"],"a"*40)
        self.assertEqual([call.args[1] for call in published.call_args_list],[".","coord/redis"])

    def test_published_consumer_proxy_and_direct_target_provenance_are_separate(self):
        commit="a"*40
        records={".":{"path":BASE,"role":"sdk","requires":{},"floor":"1.25.0"}}
        downloaded={"Path":BASE,"Version":"v0.2.0","Sum":HASH,"GoModSum":HASH,"Origin":{"Hash":commit}}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            def consume(*args, **kwargs):
                self.assertEqual(kwargs["fixture_bytes"],b"package tagged")
                env=args[7]
                self.assertEqual(env["GOPROXY"],"https://proxy.golang.org")
                self.assertEqual(env["GOSUMDB"],"sum.golang.org")
                self.assertEqual(env["GOENV"],"off")
                self.assertEqual(env["GONOSUMDB"],"none")
                self.assertEqual(env["GONOPROXY"],"none")
                self.assertEqual(env["GOINSECURE"],"none")
                (args[1]/"consumer").mkdir()
            with patch.dict(os.environ,{"GOPRIVATE":"*","GONOSUMDB":"*","GONOPROXY":"*","GOSUMDB":"off","GOENV":"custom"}), \
                    patch.object(candidate,"go_path",return_value="go"), \
                    patch.object(inventory,"resolve_ref",return_value=commit), \
                    patch.object(inventory,"validate",return_value=records), \
                    patch.object(candidate,"published_fixture",return_value=b"package tagged") as fixture, \
                    patch.object(candidate,"consumer",side_effect=consume), \
                    patch.object(candidate,"run",return_value=json.dumps(downloaded)) as command:
                candidate.published(root,".","v0.2.0")
            fixture.assert_called_once_with(root,".",commit)
            proxy,direct=command.call_args_list
            for call in (proxy,direct):
                self.assertEqual(call.args,("go","mod","download","-json",BASE+"@v0.2.0"))
                self.assertEqual(call.kwargs["env"]["GOSUMDB"],"sum.golang.org")
                self.assertTrue(call.kwargs["capture"])
            self.assertEqual(proxy.kwargs["env"]["GOPROXY"],"https://proxy.golang.org")
            self.assertEqual(direct.kwargs["env"]["GOPROXY"],"direct")
            self.assertNotEqual(proxy.kwargs["env"]["GOMODCACHE"],direct.kwargs["env"]["GOMODCACHE"])
            self.assertEqual(proxy.kwargs["cwd"].name,"consumer")
            self.assertEqual(direct.kwargs["cwd"].name,"provenance")

    def test_unknown_sdk_has_no_consumer_fixture(self):
        modules={"new":{"path":BASE+"/new","role":"sdk","requires":{}}}
        with self.assertRaisesRegex(ValueError,"missing independent consumer"):
            candidate.closure(modules,"new")
        with self.assertRaisesRegex(ValueError,"not a published SDK"):
            candidate.closure({".":{"role":"integration"}},".")

    def test_independent_graph_rejects_root_leak_upgrade_replacement_and_second_direct_import(self):
        modules={"sdk/pdpclient":{"path":BASE+"/sdk/pdpclient","role":"sdk","requires":{}},
                 "api/gen/authzv1":{"path":BASE+"/api/gen/authzv1","role":"sdk","requires":{}}}
        dirs=list(modules)
        target="sdk/pdpclient"
        graph=[{"Path":"example.test/fastiam-consumer","Main":True}]+[
            {"Path":r["path"],"Version":VERSION} for r in modules.values()]
        manifest={"Require":[{"Path":modules[target]["path"],"Version":VERSION},
                             {"Path":modules["api/gen/authzv1"]["path"],"Version":VERSION,"Indirect":True}]}
        candidate.assert_consumer_graph(target,dirs,graph,manifest,VERSION,modules)
        for records in (graph+[{"Path":BASE,"Version":VERSION}],
                        [*graph[:2],{**graph[2],"Version":"v0.3.0"}],
                        [*graph[:2],{**graph[2],"Replace":{"Path":"../api"}}]):
            with self.assertRaises(ValueError):
                candidate.assert_consumer_graph(target,dirs,records,manifest,VERSION,modules)
        manifest["Require"][1].pop("Indirect")
        with self.assertRaisesRegex(ValueError,"exactly one"):
            candidate.assert_consumer_graph(target,dirs,graph,manifest,VERSION,modules)

    def test_gorm_import_gate_does_not_confuse_metadata_with_linked_driver(self):
        candidate.assert_import_boundary("store/gorm",["gorm.io/gorm","github.com/fastabc/fastiam/store/gorm"])
        with self.assertRaisesRegex(ValueError,"concrete database driver"):
            candidate.assert_import_boundary("store/gorm",["gorm.io/driver/sqlite"])

    def test_checksum_ledger_rejects_untrusted_real_and_wrong_historical_sum(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"go.sum"
            p.write_text(f"{BASE} {VERSION} {HASH}\nexample.test/unknown v1.0.0 {HASH}\n")
            with self.assertRaisesRegex(ValueError,"untrusted real"):
                candidate.verified_sums(p,{}, {BASE},VERSION)
            p.write_text(f"{BASE} v0.1.0 {HASH}\n")
            with self.assertRaisesRegex(ValueError,"untrusted real"):
                candidate.verified_sums(p,{}, {BASE},VERSION)

    def test_source_snapshot_and_module_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            repo=root/"repo"
            repo.mkdir()
            def write(path,data):
                file=repo/path
                file.parent.mkdir(parents=True,exist_ok=True)
                file.write_text(data)
            write("go.mod",f"module {BASE}\n\ngo 1.25.0\n")
            write("LICENSE","fixture license")
            write("root.go","package fastiam")
            write("tools/testdata/root_test.go","package original")
            write("child/go.mod",f"module {BASE}/child\n\ngo 1.25.0\n")
            write("child/child.go","package child")
            write("child/internal/tests/go.mod",f"module {BASE}/child/internal/tests\n\ngo 1.25.0\n")
            write("child/internal/tests/hidden.go","package tests")
            subprocess.run(["git","-C",str(repo),"init","-q"],check=True)
            subprocess.run(["git","-C",str(repo),"add","--all"],check=True)
            subprocess.run(["git","-C",str(repo),"-c","user.name=Fixture","-c","user.email=fixture@example.invalid",
                            "-c","commit.gpgsign=false","-c","core.hooksPath=/dev/null","commit","-qm","fixture"],check=True)
            write("root.go","package changed")
            write("tools/testdata/root_test.go","package changed")
            write("untracked.go","package local")
            source=root/"source";source.mkdir()
            sha=candidate.snapshot(repo,source,"HEAD")
            self.assertEqual(len(sha),40)
            self.assertEqual(candidate.published_fixture(repo,".",sha),b"package original")
            with self.assertRaisesRegex(ValueError,"missing regular tagged consumer fixture"):
                candidate.published_fixture(repo,"coord/redis",sha)
            self.assertEqual((source/"root.go").read_text(),"package fastiam")
            self.assertFalse((source/"untracked.go").exists())
            records=inventory.records(repo,ref=sha)
            proxy=root/"proxy"
            candidate.archive(source,proxy,[".","child"],records,VERSION,"2026-01-01T00:00:00Z")
            archives=list(proxy.rglob(VERSION+".zip"))
            self.assertEqual(len(archives),2)
            with zipfile.ZipFile(proxy/BASE/"@v"/(VERSION+".zip")) as z:
                self.assertFalse(any("/child/" in n for n in z.namelist()))
            with zipfile.ZipFile(proxy/BASE/"child/@v"/(VERSION+".zip")) as z:
                self.assertFalse(any("/internal/tests/" in n for n in z.namelist()))
                self.assertEqual(z.read(BASE+"/child@"+VERSION+"/LICENSE"),b"fixture license")

    def test_cache_prewarm_metadata_without_zip(self):
        go=candidate.go_path()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            external=root/"external"
            cache=root/"cache"
            proxy=root/"candidate"
            trusted={}
            for dep,full in (("example.test/full",True),("example.test/metadata",False)):
                version="v1.0.0"
                dest=external/dep/"@v";dest.mkdir(parents=True)
                data=f"module {dep}\n\ngo 1.25.0\n".encode()
                (dest/(version+".mod")).write_bytes(data)
                (dest/(version+".info")).write_text(json.dumps({"Version":version,"Time":"2024-01-01T00:00:00Z"}))
                trusted[(dep,version+"/go.mod")]=candidate.go_mod_hash(data)
                if full:
                    prefix=dep+"@"+version+"/"
                    files={prefix+"go.mod":data,prefix+"example.go":b"package fixture\n"}
                    trusted[(dep,version)]=hash1(files)
                    with zipfile.ZipFile(dest/(version+".zip"),"w") as z:
                        for name,body in files.items():
                            z.writestr(name,body)
            env=dict(os.environ,GOMODCACHE=str(cache),GOPROXY=external.as_uri(),GOWORK="off",
                     GOTOOLCHAIN="local",GOSUMDB="sum.golang.org http://127.0.0.1:0",
                     GOPRIVATE="",GONOPROXY="none",GONOSUMDB="none")
            env.pop("GOFLAGS",None)
            calls=[]
            real_run=subprocess.run
            def record(args,*pos,**kwargs):
                calls.append([str(a) for a in args])
                return real_run(args,*pos,**kwargs)
            with patch.object(candidate.subprocess,"run",record):
                candidate.seed_proxy(cache,proxy,trusted,{BASE},VERSION,go,dict(env,GOPROXY="off"),normal=env)
            full=[c for c in calls if c[1:4]==["mod","download","-json"]]
            meta=[c for c in calls if c[1:5]==["list","-e","-m","-json"]]
            self.assertTrue(any("example.test/full@v1.0.0" in c for c in full))
            self.assertFalse(any("example.test/metadata@v1.0.0" in c for c in full))
            self.assertTrue(any("example.test/metadata@v1.0.0" in c for c in meta))
            self.assertTrue((proxy/"example.test/full/@v/v1.0.0.zip").is_file())
            self.assertTrue((proxy/"example.test/metadata/@v/v1.0.0.mod").is_file())
            self.assertFalse((proxy/"example.test/metadata/@v/v1.0.0.zip").exists())
            self.assertFalse((cache/"cache/download/example.test/metadata/@v/v1.0.0.zip").exists())

    def test_tampered_manifest_is_not_used_to_expand_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            dest=root/"cache/cache/download/example.test/module/@v"
            dest.mkdir(parents=True)
            (dest/"v1.0.0.mod").write_text("module example.test/changed")
            with self.assertRaisesRegex(ValueError,"cached manifest checksum mismatch"):
                candidate.cache_copy(root/"cache",root/"proxy","example.test/module","v1.0.0",
                                     {("example.test/module","v1.0.0/go.mod"):HASH})


if __name__=="__main__":
    unittest.main()
