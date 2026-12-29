# All candidate SDKs are covered exactly once. A newly introduced SDK must
# not turn an existing module's missing comparison into a false pass.
.scope == "frozen-public-go-api-native"
and .base_version == $base and .candidate_version == $version
and ([.results[].directory] | sort) == $expected
and all(.results[];
  .candidate_commit == $sha and .candidate_version == $version and
  (.directory as $d | if ($baseline[0].targets | index($d)) != null then
    (.status == "checked" or .status == "unchanged") and .base_version == $base
  else
    .status == "new" and .compatible == true and (.baseline_commit // "") == ""
    and (.base_version // "") == "" and (.changes // "") == ""
  end))
