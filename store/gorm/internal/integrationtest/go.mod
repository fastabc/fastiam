module github.com/fastabc/fastiam/store/gorm/internal/integrationtest

go 1.25.0

require (
	github.com/fastabc/fastiam v0.3.5
	github.com/fastabc/fastiam/store/gorm v0.0.0
	github.com/go-sql-driver/mysql v1.11.0
	github.com/jackc/pgx/v5 v5.14.1
	gorm.io/driver/mysql v1.6.1
	gorm.io/driver/postgres v1.6.3
	gorm.io/gorm v1.31.2
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	github.com/fastabc/fastkit v0.3.7 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	golang.org/x/sync v0.22.0 // indirect
	golang.org/x/text v0.41.0 // indirect
)

replace (
	github.com/fastabc/fastiam => ../../../..
	github.com/fastabc/fastiam/store/gorm => ../..
)
