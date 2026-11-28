#!/usr/bin/env node
// Build rules/data/popular-packages.json: the names of the most used packages
// of each ecosystem, which the typosquatting check (packages/core/src/
// typosquat.ts) compares dependency names against. Written for code-audit
// (Apache-2.0).
//
// This script talks to public registries and statistics services. It is run
// by hand when the list is refreshed (the tests never run it) and the result
// is committed. Usage:
//
//   node scripts/gen-popular-packages.mjs [--out <file>] [--only npm,pypi,...]
//        [--user-agent "<name/version (contact)>"] [--delay-ms 1100]
//        [--npm-pages 4] [--npm-crawl 4000] [--npm-delay-ms 300]
//        [--go-list <file>] [--maven-list <file>]
//
// Sources (all read-only GET requests, one at a time, with a pause between
// requests):
//
// - npm:      registry search API, https://registry.npmjs.org/-/v1/search
//             (the documented public search endpoint). Each result carries
//             the package's monthly download count; the script queries a
//             fixed list of broad terms, keeps every distinct name it sees,
//             and ranks them by monthly downloads. The npm registry has no
//             "top N" endpoint, so this is a sample of the most downloaded
//             packages, not an exact ranking. Keyword search misses small
//             packages that are installed as dependencies of everything
//             (`xtend`, `esutils`), so the script then reads the latest
//             manifest of the most downloaded names (registry, all
//             dependency sections, repeated up to three rounds;
//             `/<name>/latest`), collects their dependencies, and asks the
//             download-counts API (https://api.npmjs.org/downloads/point/
//             last-month/<names>, documented in npm/registry
//             docs/download-counts.md) for the monthly downloads of the new
//             names before ranking everything together.
// - PyPI:     https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json,
//             a monthly dump of the 15,000 most downloaded PyPI projects of
//             the last 30 days, computed from PyPI's public download logs
//             (ClickHouse PyPI dataset).
// - crates.io: https://crates.io/api/v1/crates?sort=recent-downloads, the
//             official API (crates.io data access policy: one request per
//             second at most and a User-Agent that identifies the client).
// - NuGet:    the NuGet search service from https://api.nuget.org/v3/index.json
//             (SearchQueryService, empty query, skip up to 3,000), ranked by
//             totalDownloads.
// - Go, Maven: neither registry publishes download statistics. The script
//             uses the curated seed lists below (well-known modules and
//             artifacts), or a list given with --go-list / --maven-list (one
//             name per line, most used first; for example an export of the
//             deps.dev BigQuery dataset), and keeps only the names the
//             registry knows (proxy.golang.org `@latest`, Maven Central
//             `maven-metadata.xml`).
//
// Output: one JSON document. For every ecosystem: `names` (most used first),
// `targets` (the first `targets` names are compared against; every name in
// `names` is known-good and never reported), `source`, `method`, `retrieved`
// and `count`.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const DEFAULT_OUT = path.join(repoRoot, "rules", "data", "popular-packages.json");
export const ECOSYSTEMS = ["npm", "PyPI", "crates.io", "NuGet", "Go", "Maven"];

/** Number of names kept per ecosystem, and how many of them are targets. */
export const LIMITS = {
  npm: { keep: 15000, targets: 5000 },
  PyPI: { keep: 15000, targets: 5000 },
  "crates.io": { keep: 8000, targets: 3000 },
  NuGet: { keep: 4000, targets: 3000 },
  Go: { keep: 5000, targets: 5000 },
  Maven: { keep: 5000, targets: 5000 },
};

// Broad search terms for the npm sample. Popularity weighs heavily in the
// registry's ranking, so the first pages of each term are dominated by the
// most downloaded packages that match it.
export const NPM_TERMS = [
  "js", "javascript", "node", "react", "types", "typescript", "util", "utils", "plugin", "eslint",
  "babel", "webpack", "vite", "rollup", "esbuild", "vue", "angular", "svelte", "next", "css",
  "postcss", "style", "test", "jest", "mocha", "mock", "cli", "aws", "azure", "google",
  "api", "http", "fetch", "request", "json", "parser", "string", "array", "object", "stream",
  "file", "path", "glob", "config", "loader", "core", "sdk", "lint", "build", "server",
  "client", "data", "async", "promise", "date", "time", "color", "crypto", "hash", "log",
  "debug", "type", "tool", "ui", "component", "icon", "markdown", "yaml", "xml", "graphql",
  "database", "sql", "cache", "fs", "event", "polyfill", "shim", "is", "to", "get",
  "map", "regex", "buffer", "url", "module", "esm", "import", "prettier", "tailwind", "lodash",
  "redux", "express", "fastify", "nest", "prisma", "mongo", "redis", "grpc", "protobuf", "opentelemetry",
  "sentry", "firebase", "electron", "native", "expo", "image", "pdf", "zip", "compress", "browser",
  "dom", "html", "template", "i18n", "locale", "uuid", "env", "process", "shell", "exec",
  "semver", "version", "git", "github", "docker", "cloud", "auth", "oauth", "jwt", "validate",
  "schema", "form", "router", "socket", "websocket", "worker", "queue", "math", "number", "random",
  "ansi", "terminal", "prompt", "argv", "option", "match", "fast", "tiny", "helper", "babel-plugin",
  "eslint-plugin", "storybook", "testing-library", "smithy", "radix", "emotion", "mui", "ast", "compiler", "source-map",
  "minify", "ts", "vitest", "playwright", "puppeteer", "cypress", "aws-sdk", "otel", "nx", "turbo",
];

// Curated seed list for Go: widely imported modules. Only the module path is
// used; the registry check below drops any that do not resolve.
export const GO_SEED = [
  "github.com/stretchr/testify", "github.com/google/uuid", "github.com/pkg/errors", "github.com/sirupsen/logrus",
  "github.com/spf13/cobra", "github.com/spf13/pflag", "github.com/spf13/viper", "github.com/davecgh/go-spew",
  "github.com/pmezard/go-difflib", "github.com/golang/protobuf", "google.golang.org/protobuf", "google.golang.org/grpc",
  "google.golang.org/genproto", "google.golang.org/api", "golang.org/x/net", "golang.org/x/sys", "golang.org/x/text",
  "golang.org/x/crypto", "golang.org/x/sync", "golang.org/x/oauth2", "golang.org/x/time", "golang.org/x/tools",
  "golang.org/x/mod", "golang.org/x/term", "golang.org/x/exp", "golang.org/x/image", "gopkg.in/yaml.v2",
  "gopkg.in/yaml.v3", "gopkg.in/check.v1", "gopkg.in/inf.v0", "github.com/gin-gonic/gin", "github.com/gorilla/mux",
  "github.com/gorilla/websocket", "github.com/go-chi/chi", "github.com/labstack/echo", "github.com/gofiber/fiber",
  "github.com/valyala/fasthttp", "github.com/json-iterator/go", "github.com/modern-go/reflect2", "github.com/modern-go/concurrent",
  "github.com/google/go-cmp", "github.com/google/gofuzz", "github.com/google/go-github", "github.com/google/btree",
  "github.com/google/gnostic", "github.com/google/pprof", "github.com/golang/mock", "github.com/golang/glog",
  "github.com/golang/groupcache", "github.com/golang/snappy", "github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go",
  "github.com/go-sql-driver/mysql", "github.com/lib/pq", "github.com/jackc/pgx", "github.com/mattn/go-sqlite3",
  "github.com/mattn/go-isatty", "github.com/mattn/go-colorable", "github.com/mattn/go-runewidth", "github.com/jmoiron/sqlx",
  "gorm.io/gorm", "gorm.io/driver/postgres", "gorm.io/driver/mysql", "github.com/go-redis/redis", "github.com/redis/go-redis",
  "go.mongodb.org/mongo-driver", "github.com/aws/aws-sdk-go", "github.com/aws/aws-sdk-go-v2", "github.com/aws/smithy-go",
  "github.com/Azure/azure-sdk-for-go", "cloud.google.com/go", "cloud.google.com/go/storage", "cloud.google.com/go/compute",
  "github.com/prometheus/client_golang", "github.com/prometheus/client_model", "github.com/prometheus/common",
  "github.com/prometheus/procfs", "github.com/beorn7/perks", "github.com/cespare/xxhash", "go.uber.org/zap",
  "go.uber.org/atomic", "go.uber.org/multierr", "go.uber.org/goleak", "go.uber.org/mock", "go.uber.org/fx", "go.uber.org/dig",
  "github.com/rs/zerolog", "github.com/hashicorp/go-multierror", "github.com/hashicorp/errwrap", "github.com/hashicorp/go-version",
  "github.com/hashicorp/hcl", "github.com/hashicorp/golang-lru", "github.com/hashicorp/go-cleanhttp", "github.com/hashicorp/go-retryablehttp",
  "github.com/hashicorp/consul/api", "github.com/hashicorp/vault/api", "github.com/hashicorp/terraform-plugin-sdk",
  "github.com/fsnotify/fsnotify", "github.com/mitchellh/mapstructure", "github.com/mitchellh/go-homedir",
  "github.com/magiconair/properties", "github.com/pelletier/go-toml", "github.com/BurntSushi/toml", "github.com/subosito/gotenv",
  "github.com/joho/godotenv", "github.com/kelseyhightower/envconfig", "github.com/caarlos0/env", "github.com/urfave/cli",
  "github.com/alecthomas/kingpin", "github.com/fatih/color", "github.com/olekukonko/tablewriter", "github.com/charmbracelet/bubbletea",
  "github.com/charmbracelet/lipgloss", "github.com/onsi/ginkgo", "github.com/onsi/gomega", "github.com/kr/pretty", "github.com/kr/text",
  "github.com/gogo/protobuf", "github.com/grpc-ecosystem/grpc-gateway", "github.com/grpc-ecosystem/go-grpc-middleware",
  "github.com/opentracing/opentracing-go", "go.opentelemetry.io/otel", "go.opentelemetry.io/otel/trace", "go.opentelemetry.io/otel/sdk",
  "go.opentelemetry.io/otel/metric", "go.opentelemetry.io/contrib", "go.opencensus.io", "k8s.io/api", "k8s.io/apimachinery",
  "k8s.io/client-go", "k8s.io/klog", "k8s.io/utils", "k8s.io/kube-openapi", "k8s.io/apiextensions-apiserver", "sigs.k8s.io/yaml",
  "sigs.k8s.io/controller-runtime", "sigs.k8s.io/structured-merge-diff", "sigs.k8s.io/json", "github.com/docker/docker",
  "github.com/docker/go-connections", "github.com/docker/go-units", "github.com/docker/cli", "github.com/opencontainers/go-digest",
  "github.com/opencontainers/image-spec", "github.com/opencontainers/runc", "github.com/containerd/containerd",
  "github.com/moby/term", "github.com/moby/sys", "github.com/Microsoft/go-winio", "github.com/gogo/googleapis",
  "github.com/imdario/mergo", "dario.cat/mergo", "github.com/evanphx/json-patch", "github.com/go-logr/logr", "github.com/go-logr/stdr",
  "github.com/go-openapi/jsonpointer", "github.com/go-openapi/jsonreference", "github.com/go-openapi/swag", "github.com/go-openapi/spec",
  "github.com/mailru/easyjson", "github.com/josharian/intern", "github.com/emicklei/go-restful", "github.com/munnerz/goautoneg",
  "github.com/gregjones/httpcache", "github.com/peterbourgon/diskv", "github.com/spf13/afero", "github.com/spf13/cast",
  "github.com/spf13/jwalterweatherman", "github.com/hashicorp/hcl/v2", "github.com/zclconf/go-cty", "github.com/agext/levenshtein",
  "github.com/sergi/go-diff", "github.com/klauspost/compress", "github.com/klauspost/cpuid", "github.com/pierrec/lz4",
  "github.com/andybalholm/brotli", "github.com/ulikunitz/xz", "github.com/dustin/go-humanize", "github.com/go-playground/validator",
  "github.com/go-playground/locales", "github.com/go-playground/universal-translator", "github.com/leodido/go-urn",
  "github.com/ugorji/go", "github.com/goccy/go-json", "github.com/bytedance/sonic", "github.com/tidwall/gjson", "github.com/tidwall/sjson",
  "github.com/tidwall/match", "github.com/tidwall/pretty", "github.com/buger/jsonparser", "github.com/valyala/bytebufferpool",
  "github.com/robfig/cron", "github.com/shopspring/decimal", "github.com/gofrs/uuid", "github.com/satori/go.uuid",
  "github.com/oklog/ulid", "github.com/rs/cors", "github.com/rs/xid", "github.com/gorilla/handlers", "github.com/gorilla/sessions",
  "github.com/gorilla/securecookie", "github.com/julienschmidt/httprouter", "github.com/go-kit/kit", "github.com/go-kit/log",
  "github.com/go-logfmt/logfmt", "github.com/nats-io/nats.go", "github.com/segmentio/kafka-go", "github.com/Shopify/sarama",
  "github.com/IBM/sarama", "github.com/confluentinc/confluent-kafka-go", "github.com/streadway/amqp", "github.com/rabbitmq/amqp091-go",
  "github.com/elastic/go-elasticsearch", "github.com/olivere/elastic", "github.com/minio/minio-go", "github.com/minio/sha256-simd",
  "github.com/cenkalti/backoff", "github.com/avast/retry-go", "github.com/patrickmn/go-cache", "github.com/allegro/bigcache",
  "github.com/dgraph-io/ristretto", "github.com/dgraph-io/badger", "go.etcd.io/etcd/client/v3", "go.etcd.io/bbolt",
  "github.com/boltdb/bolt", "github.com/syndtr/goleveldb", "github.com/cockroachdb/errors", "github.com/getsentry/sentry-go",
  "github.com/DataDog/datadog-go", "github.com/opentracing/opentracing-go", "github.com/uber/jaeger-client-go",
  "github.com/stretchr/objx", "github.com/vektra/mockery", "github.com/DATA-DOG/go-sqlmock", "github.com/jarcoal/httpmock",
  "github.com/h2non/gock", "github.com/smartystreets/goconvey", "github.com/frankban/quicktest", "gotest.tools",
  "github.com/google/wire", "github.com/samber/lo", "github.com/hashicorp/go-hclog", "github.com/hashicorp/go-plugin",
  "github.com/hashicorp/yamux", "github.com/hashicorp/memberlist", "github.com/hashicorp/raft", "github.com/miekg/dns",
  "github.com/vishvananda/netlink", "github.com/coreos/go-systemd", "github.com/coreos/go-oidc", "github.com/godbus/dbus",
  "github.com/cilium/ebpf", "github.com/containernetworking/cni", "github.com/blang/semver", "github.com/Masterminds/semver",
  "github.com/Masterminds/sprig", "github.com/Masterminds/goutils", "github.com/huandu/xstrings", "github.com/shopspring/decimal",
  "github.com/xeipuuv/gojsonschema", "github.com/santhosh-tekuri/jsonschema", "github.com/getkin/kin-openapi",
  "github.com/swaggo/swag", "github.com/99designs/gqlgen", "github.com/graph-gophers/graphql-go", "github.com/vektah/gqlparser",
  "github.com/PuerkitoBio/goquery", "github.com/andybalholm/cascadia", "github.com/gocolly/colly", "github.com/chromedp/chromedp",
  "github.com/go-git/go-git", "github.com/xanzy/ssh-agent", "github.com/ProtonMail/go-crypto", "github.com/cloudflare/circl",
  "filippo.io/edwards25519", "github.com/aead/chacha20", "github.com/minio/highwayhash", "lukechampine.com/blake3",
  "github.com/ethereum/go-ethereum", "github.com/btcsuite/btcd", "github.com/libp2p/go-libp2p", "github.com/ipfs/go-cid",
  "github.com/multiformats/go-multiaddr", "github.com/quic-go/quic-go", "github.com/pion/webrtc", "nhooyr.io/websocket",
  "github.com/coder/websocket", "github.com/gobwas/ws", "github.com/twmb/franz-go", "github.com/ClickHouse/clickhouse-go",
  "github.com/jackc/pgconn", "github.com/jackc/pgtype", "github.com/jackc/puddle", "github.com/georgysavva/scany",
  "github.com/uptrace/bun", "entgo.io/ent", "github.com/volatiletech/sqlboiler", "github.com/golang-migrate/migrate",
  "github.com/pressly/goose", "github.com/Masterminds/squirrel", "github.com/doug-martin/goqu", "modernc.org/sqlite",
  "github.com/glebarez/sqlite", "github.com/tursodatabase/libsql-client-go", "github.com/sashabaranov/go-openai",
  "github.com/anthropics/anthropic-sdk-go", "github.com/openai/openai-go", "github.com/tmc/langchaingo", "github.com/expr-lang/expr",
  "github.com/antonmedv/expr", "github.com/google/cel-go", "github.com/open-policy-agent/opa", "github.com/hashicorp/go-getter",
  "github.com/pkg/sftp", "github.com/kevinburke/ssh_config", "github.com/mattn/go-shellwords", "github.com/google/shlex",
  "github.com/kballard/go-shellquote", "github.com/alecthomas/chroma", "github.com/yuin/goldmark", "github.com/russross/blackfriday",
  "github.com/gomarkdown/markdown", "github.com/microcosm-cc/bluemonday", "github.com/aymerick/douceur", "github.com/gorilla/css",
  "github.com/disintegration/imaging", "github.com/nfnt/resize", "golang.org/x/arch", "golang.org/x/vuln", "golang.org/x/telemetry",
];

// Curated seed list for Maven Central: groupId:artifactId of widely used
// artifacts.
export const MAVEN_SEED = [
  "junit:junit", "org.junit.jupiter:junit-jupiter", "org.junit.jupiter:junit-jupiter-api", "org.junit.jupiter:junit-jupiter-engine",
  "org.junit.jupiter:junit-jupiter-params", "org.junit.platform:junit-platform-launcher", "org.junit.vintage:junit-vintage-engine",
  "org.mockito:mockito-core", "org.mockito:mockito-junit-jupiter", "org.mockito:mockito-inline", "org.assertj:assertj-core",
  "org.hamcrest:hamcrest", "org.hamcrest:hamcrest-core", "org.hamcrest:hamcrest-library", "org.testng:testng",
  "org.slf4j:slf4j-api", "org.slf4j:slf4j-simple", "org.slf4j:slf4j-log4j12", "org.slf4j:jcl-over-slf4j", "org.slf4j:jul-to-slf4j",
  "org.slf4j:log4j-over-slf4j", "ch.qos.logback:logback-classic", "ch.qos.logback:logback-core", "org.apache.logging.log4j:log4j-api",
  "org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-slf4j-impl", "org.apache.logging.log4j:log4j-slf4j2-impl",
  "log4j:log4j", "commons-logging:commons-logging", "com.google.guava:guava", "com.google.guava:failureaccess",
  "com.google.code.gson:gson", "com.google.code.findbugs:jsr305", "com.google.errorprone:error_prone_annotations",
  "com.google.j2objc:j2objc-annotations", "com.google.protobuf:protobuf-java", "com.google.protobuf:protobuf-java-util",
  "com.google.inject:guice", "com.google.auto.value:auto-value", "com.google.auto.value:auto-value-annotations",
  "com.google.auto.service:auto-service", "com.google.api-client:google-api-client", "com.google.http-client:google-http-client",
  "com.google.cloud:google-cloud-storage", "com.google.cloud:google-cloud-core", "com.google.api:gax", "com.google.api.grpc:proto-google-common-protos",
  "com.google.truth:truth", "com.google.dagger:dagger", "com.google.dagger:dagger-compiler", "com.fasterxml.jackson.core:jackson-databind",
  "com.fasterxml.jackson.core:jackson-core", "com.fasterxml.jackson.core:jackson-annotations",
  "com.fasterxml.jackson.datatype:jackson-datatype-jsr310", "com.fasterxml.jackson.datatype:jackson-datatype-jdk8",
  "com.fasterxml.jackson.module:jackson-module-kotlin", "com.fasterxml.jackson.module:jackson-module-parameter-names",
  "com.fasterxml.jackson.dataformat:jackson-dataformat-yaml", "com.fasterxml.jackson.dataformat:jackson-dataformat-xml",
  "com.fasterxml.jackson.dataformat:jackson-dataformat-csv", "com.fasterxml.jackson.dataformat:jackson-dataformat-cbor",
  "com.fasterxml.woodstox:woodstox-core", "org.codehaus.woodstox:stax2-api", "org.yaml:snakeyaml", "org.json:json",
  "com.googlecode.json-simple:json-simple", "com.alibaba:fastjson", "com.alibaba.fastjson2:fastjson2", "com.jayway.jsonpath:json-path",
  "net.minidev:json-smart", "org.apache.commons:commons-lang3", "org.apache.commons:commons-collections4",
  "org.apache.commons:commons-text", "org.apache.commons:commons-compress", "org.apache.commons:commons-math3",
  "org.apache.commons:commons-pool2", "org.apache.commons:commons-csv", "org.apache.commons:commons-exec",
  "org.apache.commons:commons-configuration2", "commons-io:commons-io", "commons-codec:commons-codec", "commons-lang:commons-lang",
  "commons-collections:commons-collections", "commons-cli:commons-cli", "commons-beanutils:commons-beanutils",
  "commons-fileupload:commons-fileupload", "commons-validator:commons-validator", "commons-net:commons-net",
  "org.apache.httpcomponents:httpclient", "org.apache.httpcomponents:httpcore", "org.apache.httpcomponents:httpmime",
  "org.apache.httpcomponents.client5:httpclient5", "org.apache.httpcomponents.core5:httpcore5", "com.squareup.okhttp3:okhttp",
  "com.squareup.okhttp3:logging-interceptor", "com.squareup.okhttp3:mockwebserver", "com.squareup.okio:okio",
  "com.squareup.retrofit2:retrofit", "com.squareup.retrofit2:converter-gson", "com.squareup.moshi:moshi", "com.squareup:javapoet",
  "org.springframework:spring-core", "org.springframework:spring-context", "org.springframework:spring-beans",
  "org.springframework:spring-web", "org.springframework:spring-webmvc", "org.springframework:spring-aop",
  "org.springframework:spring-jdbc", "org.springframework:spring-tx", "org.springframework:spring-test",
  "org.springframework:spring-expression", "org.springframework:spring-jcl", "org.springframework:spring-orm",
  "org.springframework:spring-webflux", "org.springframework:spring-messaging", "org.springframework:spring-jms",
  "org.springframework.boot:spring-boot", "org.springframework.boot:spring-boot-autoconfigure",
  "org.springframework.boot:spring-boot-starter", "org.springframework.boot:spring-boot-starter-web",
  "org.springframework.boot:spring-boot-starter-test", "org.springframework.boot:spring-boot-starter-data-jpa",
  "org.springframework.boot:spring-boot-starter-actuator", "org.springframework.boot:spring-boot-starter-security",
  "org.springframework.boot:spring-boot-starter-validation", "org.springframework.boot:spring-boot-starter-webflux",
  "org.springframework.boot:spring-boot-starter-logging", "org.springframework.boot:spring-boot-starter-jdbc",
  "org.springframework.boot:spring-boot-devtools", "org.springframework.boot:spring-boot-configuration-processor",
  "org.springframework.boot:spring-boot-maven-plugin", "org.springframework.boot:spring-boot-dependencies",
  "org.springframework.security:spring-security-core", "org.springframework.security:spring-security-web",
  "org.springframework.security:spring-security-config", "org.springframework.data:spring-data-jpa",
  "org.springframework.data:spring-data-commons", "org.springframework.cloud:spring-cloud-dependencies",
  "org.hibernate:hibernate-core", "org.hibernate.orm:hibernate-core", "org.hibernate.validator:hibernate-validator",
  "org.hibernate:hibernate-validator", "jakarta.persistence:jakarta.persistence-api", "jakarta.validation:jakarta.validation-api",
  "jakarta.servlet:jakarta.servlet-api", "jakarta.annotation:jakarta.annotation-api", "jakarta.xml.bind:jakarta.xml.bind-api",
  "jakarta.ws.rs:jakarta.ws.rs-api", "jakarta.inject:jakarta.inject-api", "jakarta.activation:jakarta.activation-api",
  "javax.servlet:javax.servlet-api", "javax.servlet:servlet-api", "javax.annotation:javax.annotation-api",
  "javax.validation:validation-api", "javax.xml.bind:jaxb-api", "javax.inject:javax.inject", "javax.persistence:javax.persistence-api",
  "javax.ws.rs:javax.ws.rs-api", "javax.activation:activation", "javax.mail:mail", "com.sun.mail:javax.mail",
  "org.glassfish.jaxb:jaxb-runtime", "org.glassfish.jersey.core:jersey-server", "org.glassfish.jersey.core:jersey-client",
  "org.projectlombok:lombok", "org.mapstruct:mapstruct", "org.mapstruct:mapstruct-processor", "org.jetbrains:annotations",
  "org.jetbrains.kotlin:kotlin-stdlib", "org.jetbrains.kotlin:kotlin-stdlib-jdk8", "org.jetbrains.kotlin:kotlin-reflect",
  "org.jetbrains.kotlinx:kotlinx-coroutines-core", "org.jetbrains.kotlinx:kotlinx-serialization-json", "org.scala-lang:scala-library",
  "org.checkerframework:checker-qual", "org.ow2.asm:asm", "org.ow2.asm:asm-commons", "net.bytebuddy:byte-buddy",
  "net.bytebuddy:byte-buddy-agent", "org.objenesis:objenesis", "org.javassist:javassist", "cglib:cglib", "org.aspectj:aspectjweaver",
  "org.aspectj:aspectjrt", "aopalliance:aopalliance", "io.netty:netty-all", "io.netty:netty-handler", "io.netty:netty-codec-http",
  "io.netty:netty-transport", "io.netty:netty-buffer", "io.netty:netty-common", "io.netty:netty-codec", "io.netty:netty-resolver",
  "io.grpc:grpc-api", "io.grpc:grpc-core", "io.grpc:grpc-netty-shaded", "io.grpc:grpc-protobuf", "io.grpc:grpc-stub",
  "io.projectreactor:reactor-core", "io.projectreactor.netty:reactor-netty", "io.reactivex.rxjava3:rxjava", "io.reactivex.rxjava2:rxjava",
  "io.micrometer:micrometer-core", "io.micrometer:micrometer-registry-prometheus", "io.opentelemetry:opentelemetry-api",
  "io.opentelemetry:opentelemetry-sdk", "io.prometheus:simpleclient", "io.dropwizard.metrics:metrics-core", "io.swagger:swagger-annotations",
  "io.swagger.core.v3:swagger-annotations", "org.springdoc:springdoc-openapi-starter-webmvc-ui", "io.springfox:springfox-swagger2",
  "io.jsonwebtoken:jjwt", "io.jsonwebtoken:jjwt-api", "io.jsonwebtoken:jjwt-impl", "io.jsonwebtoken:jjwt-jackson",
  "com.auth0:java-jwt", "com.nimbusds:nimbus-jose-jwt", "org.bouncycastle:bcprov-jdk18on", "org.bouncycastle:bcprov-jdk15on",
  "org.bouncycastle:bcpkix-jdk18on", "mysql:mysql-connector-java", "com.mysql:mysql-connector-j", "org.postgresql:postgresql",
  "com.h2database:h2", "org.xerial:sqlite-jdbc", "org.mariadb.jdbc:mariadb-java-client", "com.oracle.database.jdbc:ojdbc8",
  "com.microsoft.sqlserver:mssql-jdbc", "com.zaxxer:HikariCP", "org.mybatis:mybatis", "org.mybatis:mybatis-spring",
  "com.baomidou:mybatis-plus-boot-starter", "org.flywaydb:flyway-core", "org.liquibase:liquibase-core", "org.jooq:jooq",
  "redis.clients:jedis", "io.lettuce:lettuce-core", "org.redisson:redisson", "org.mongodb:mongodb-driver-sync",
  "org.apache.kafka:kafka-clients", "org.apache.kafka:kafka_2.13", "org.apache.zookeeper:zookeeper", "org.apache.curator:curator-framework",
  "org.elasticsearch.client:elasticsearch-rest-high-level-client", "co.elastic.clients:elasticsearch-java", "org.apache.lucene:lucene-core",
  "org.apache.hadoop:hadoop-common", "org.apache.spark:spark-core_2.12", "org.apache.spark:spark-sql_2.12", "org.apache.avro:avro",
  "org.apache.parquet:parquet-hadoop", "org.apache.thrift:libthrift", "org.apache.poi:poi", "org.apache.poi:poi-ooxml",
  "org.apache.pdfbox:pdfbox", "com.itextpdf:itextpdf", "org.apache.tika:tika-core", "org.jsoup:jsoup", "org.freemarker:freemarker",
  "org.thymeleaf:thymeleaf", "org.apache.velocity:velocity-engine-core", "com.github.ben-manes.caffeine:caffeine", "org.ehcache:ehcache",
  "javax.cache:cache-api", "org.apache.tomcat.embed:tomcat-embed-core", "org.eclipse.jetty:jetty-server", "org.eclipse.jetty:jetty-servlet",
  "io.undertow:undertow-core", "io.vertx:vertx-core", "io.quarkus:quarkus-core", "io.micronaut:micronaut-core", "io.dropwizard:dropwizard-core",
  "org.apache.maven.plugins:maven-compiler-plugin", "org.apache.maven.plugins:maven-surefire-plugin", "org.apache.maven.plugins:maven-jar-plugin",
  "org.apache.maven.plugins:maven-shade-plugin", "org.apache.maven.plugins:maven-assembly-plugin", "org.apache.maven.plugins:maven-resources-plugin",
  "org.apache.maven.plugins:maven-source-plugin", "org.apache.maven.plugins:maven-javadoc-plugin", "org.apache.maven.plugins:maven-deploy-plugin",
  "org.apache.maven.plugins:maven-install-plugin", "org.apache.maven.plugins:maven-clean-plugin", "org.apache.maven.plugins:maven-failsafe-plugin",
  "org.apache.maven.plugins:maven-enforcer-plugin", "org.apache.maven.plugins:maven-dependency-plugin", "org.apache.maven:maven-core",
  "org.apache.maven:maven-plugin-api", "org.codehaus.mojo:exec-maven-plugin", "org.jacoco:jacoco-maven-plugin",
  "org.awaitility:awaitility", "org.testcontainers:testcontainers", "org.testcontainers:junit-jupiter", "com.github.tomakehurst:wiremock-jre8",
  "org.wiremock:wiremock", "io.rest-assured:rest-assured", "org.skyscreamer:jsonassert", "org.xmlunit:xmlunit-core",
  "org.apache.camel:camel-core", "org.quartz-scheduler:quartz", "joda-time:joda-time", "org.threeten:threetenbp",
  "com.amazonaws:aws-java-sdk-core", "com.amazonaws:aws-java-sdk-s3", "software.amazon.awssdk:s3", "software.amazon.awssdk:sdk-core",
  "software.amazon.awssdk:bom", "software.amazon.awssdk:auth", "software.amazon.awssdk:dynamodb", "com.azure:azure-core",
  "com.azure:azure-identity", "com.azure:azure-storage-blob", "com.microsoft.azure:azure", "com.typesafe:config",
  "com.typesafe.akka:akka-actor_2.13", "com.lmax:disruptor", "org.xerial.snappy:snappy-java", "com.github.luben:zstd-jni",
  "org.lz4:lz4-java", "com.esotericsoftware:kryo", "org.apache.commons:commons-dbcp2", "net.java.dev.jna:jna", "net.java.dev.jna:jna-platform",
  "info.picocli:picocli", "com.beust:jcommander", "args4j:args4j", "com.opencsv:opencsv", "org.apache.xmlbeans:xmlbeans",
  "xerces:xercesImpl", "xml-apis:xml-apis", "dom4j:dom4j", "org.dom4j:dom4j", "jaxen:jaxen", "com.thoughtworks.xstream:xstream",
  "org.reflections:reflections", "io.github.classgraph:classgraph", "org.antlr:antlr4-runtime", "org.mvel:mvel2",
  "org.codehaus.groovy:groovy", "org.apache.groovy:groovy", "org.graalvm.sdk:graal-sdk", "com.h2database:h2-mvstore",
];

export function parseArgs(argv) {
  const options = {
    out: DEFAULT_OUT,
    only: new Set(ECOSYSTEMS),
    userAgent: "popular-package-list-generator/1.0 (read-only, rate-limited)",
    delayMs: 1100,
    npmPages: 4,
    npmCrawl: 4000,
    npmDelayMs: 300,
    goList: undefined,
    mavenList: undefined,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const value = () => {
      const next = argv[index + 1];
      if (next === undefined) throw new Error(`${arg} needs a value`);
      index += 1;
      return next;
    };
    if (arg === "--out") options.out = path.resolve(value());
    else if (arg === "--only") {
      const wanted = value().split(",").map((item) => item.trim().toLowerCase());
      options.only = new Set(ECOSYSTEMS.filter((eco) => wanted.includes(eco.toLowerCase())));
    } else if (arg === "--user-agent") options.userAgent = value();
    else if (arg === "--delay-ms") options.delayMs = Math.max(250, Number(value()) || 1100);
    else if (arg === "--npm-crawl") options.npmCrawl = Math.max(0, Math.min(20000, Number(value()) || 0));
    else if (arg === "--npm-delay-ms") options.npmDelayMs = Math.max(100, Number(value()) || 300);
    else if (arg === "--npm-pages") options.npmPages = Math.max(1, Math.min(20, Number(value()) || 4));
    else if (arg === "--go-list") options.goList = path.resolve(value());
    else if (arg === "--maven-list") options.mavenList = path.resolve(value());
    else throw new Error(`unknown argument ${arg}`);
  }
  return options;
}

/** Rank `{ name, count }` entries: highest count first, first seen wins, no duplicates. */
export function rankNames(entries, keep) {
  const best = new Map();
  for (const entry of entries) {
    if (typeof entry?.name !== "string" || !entry.name) continue;
    const count = Number.isFinite(entry.count) ? entry.count : 0;
    const previous = best.get(entry.name);
    if (previous === undefined || count > previous) best.set(entry.name, count);
  }
  return [...best.entries()]
    .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .slice(0, keep)
    .map(([name]) => name);
}

/** Names of a list file: one per line, `#` comments and blank lines ignored. */
export function readListFile(file) {
  return fs
    .readFileSync(file, "utf8")
    .split(/\r?\n/)
    .map((line) => line.replace(/#.*$/, "").trim())
    .filter(Boolean);
}

/** The output document; `sections` maps an ecosystem to its section. */
export function assemble(sections, generated) {
  const ecosystems = {};
  for (const eco of ECOSYSTEMS) {
    const section = sections[eco];
    if (!section) continue;
    ecosystems[eco] = {
      source: section.source,
      method: section.method,
      retrieved: section.retrieved,
      count: section.names.length,
      targets: Math.min(section.targets, section.names.length),
      names: section.names,
    };
  }
  return {
    schema: 1,
    description:
      "Most used package names per ecosystem for the code-audit typosquatting check (dep-typosquat). The first `targets` names of each list are compared against; every listed name is known and never reported. Regenerate with scripts/gen-popular-packages.mjs.",
    generated,
    generator: "scripts/gen-popular-packages.mjs",
    sample: false,
    ecosystems,
  };
}

/** JSON with one name per line, so a refresh produces a readable diff. */
export function render(document) {
  const lines = ["{"];
  const top = Object.entries(document).filter(([key]) => key !== "ecosystems");
  for (const [key, value] of top) lines.push(`  ${JSON.stringify(key)}: ${JSON.stringify(value)},`);
  lines.push('  "ecosystems": {');
  const ecos = Object.entries(document.ecosystems);
  ecos.forEach(([eco, section], ecoIndex) => {
    lines.push(`    ${JSON.stringify(eco)}: {`);
    for (const [key, value] of Object.entries(section)) {
      if (key === "names") continue;
      lines.push(`      ${JSON.stringify(key)}: ${JSON.stringify(value)},`);
    }
    lines.push('      "names": [');
    section.names.forEach((name, index) => {
      lines.push(`        ${JSON.stringify(name)}${index < section.names.length - 1 ? "," : ""}`);
    });
    lines.push("      ]");
    lines.push(`    }${ecoIndex < ecos.length - 1 ? "," : ""}`);
  });
  lines.push("  }");
  lines.push("}");
  return `${lines.join("\n")}\n`;
}

// ---------------------------------------------------------------------------
// Network part (not used by the tests).

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function makeClient(options) {
  let last = 0;
  async function request(url, init = {}) {
    const wait = last + options.delayMs - Date.now();
    if (wait > 0) await sleep(wait);
    last = Date.now();
    for (let attempt = 0; ; attempt += 1) {
      const response = await fetch(url, {
        ...init,
        headers: { "user-agent": options.userAgent, accept: "application/json", ...(init.headers ?? {}) },
        signal: AbortSignal.timeout(30_000),
      });
      if ((response.status === 429 || response.status >= 500) && attempt < 3) {
        await sleep(options.delayMs * 2 ** (attempt + 2));
        continue;
      }
      return response;
    }
  }
  return {
    request,
    async json(url) {
      const response = await request(url);
      if (!response.ok) throw new Error(`GET ${url}: HTTP ${response.status}`);
      return response.json();
    },
  };
}

const today = () => new Date().toISOString().slice(0, 10);

async function collectNpm(client, options) {
  const entries = [];
  for (const term of NPM_TERMS) {
    for (let page = 0; page < options.npmPages; page += 1) {
      const url = `https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(term)}&size=250&from=${page * 250}`;
      let body;
      try {
        body = await client.json(url);
      } catch (error) {
        process.stderr.write(`npm: ${error.message}; term skipped\n`);
        break;
      }
      const objects = Array.isArray(body?.objects) ? body.objects : [];
      for (const object of objects) {
        entries.push({ name: object?.package?.name, count: Number(object?.downloads?.monthly) });
      }
      if (objects.length < 250) break;
    }
  }
  const searched = entries.length;
  // Dependencies of the most downloaded names, with their own download
  // counts. Repeated for names that enter the top through an earlier round.
  const npmClient = makeClient({ ...options, delayMs: options.npmDelayMs });
  const seen = new Set(entries.map((entry) => entry.name).filter(Boolean));
  const crawled = new Set();
  let added = 0;
  for (let round = 0; round < 3; round += 1) {
    const crawl = rankNames(entries, options.npmCrawl).filter((name) => !crawled.has(name));
    if (crawl.length === 0) break;
    const fresh = new Set();
    for (const name of crawl) {
      crawled.add(name);
      const escaped = name.startsWith("@") ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name);
      let manifest;
      try {
        manifest = await npmClient.json(`https://registry.npmjs.org/${escaped}/latest`);
      } catch (error) {
        process.stderr.write(`npm: ${error.message}; manifest skipped\n`);
        continue;
      }
      for (const section of ["dependencies", "optionalDependencies", "peerDependencies", "devDependencies"]) {
        const deps = manifest?.[section];
        if (!deps || typeof deps !== "object") continue;
        for (const dep of Object.keys(deps)) {
          if (!seen.has(dep) && /^(?:@[a-z0-9][\w.-]*\/)?[a-z0-9][\w.-]*$/.test(dep)) {
            seen.add(dep);
            fresh.add(dep);
          }
        }
      }
    }
    const unscoped = [...fresh].filter((name) => !name.startsWith("@"));
    for (let index = 0; index < unscoped.length; index += 128) {
      const batch = unscoped.slice(index, index + 128);
      try {
        const body = await npmClient.json(`https://api.npmjs.org/downloads/point/last-month/${batch.join(",")}`);
        for (const name of batch) entries.push({ name, count: Number(body?.[name]?.downloads) });
      } catch (error) {
        process.stderr.write(`npm: ${error.message}; download counts skipped\n`);
      }
    }
    for (const name of [...fresh].filter((item) => item.startsWith("@"))) {
      try {
        const body = await npmClient.json(`https://api.npmjs.org/downloads/point/last-month/${name}`);
        entries.push({ name, count: Number(body?.downloads) });
      } catch (error) {
        process.stderr.write(`npm: ${error.message}; download count skipped\n`);
      }
    }
    added += fresh.size;
    process.stderr.write(`npm: round ${round + 1}: ${crawl.length} manifests, ${fresh.size} new names\n`);
  }
  return {
    source:
      "https://registry.npmjs.org/-/v1/search (npm registry public search API), https://registry.npmjs.org/<name>/latest and https://api.npmjs.org/downloads/point/last-month/ (npm download counts API)",
    method: `union of the first ${options.npmPages * 250} results of ${NPM_TERMS.length} broad search terms (${searched} results) and the dependencies (all four sections) of the ${crawled.size} most downloaded names, in up to three rounds (${added} more names), ranked by monthly downloads`,
    retrieved: today(),
    names: rankNames(entries, LIMITS.npm.keep),
    targets: LIMITS.npm.targets,
  };
}

async function collectPypi(client) {
  const url = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json";
  const body = await client.json(url);
  const rows = Array.isArray(body?.rows) ? body.rows : [];
  return {
    source: `${url} (hugovk/top-pypi-packages: 30-day download counts from the public ClickHouse PyPI dataset; last_update ${body?.last_update ?? "unknown"})`,
    method: "top projects by 30-day downloads",
    retrieved: today(),
    names: rankNames(
      rows.map((row) => ({ name: String(row?.project ?? "").toLowerCase().replace(/[-_.]+/g, "-"), count: Number(row?.download_count) })),
      LIMITS.PyPI.keep,
    ),
    targets: LIMITS.PyPI.targets,
  };
}

async function collectCrates(client) {
  const entries = [];
  let next = "?sort=recent-downloads&per_page=100";
  while (next && entries.length < LIMITS["crates.io"].keep) {
    const body = await client.json(`https://crates.io/api/v1/crates${next}`);
    for (const crate of Array.isArray(body?.crates) ? body.crates : []) {
      entries.push({ name: crate?.name, count: Number(crate?.recent_downloads ?? crate?.downloads) });
    }
    next = typeof body?.meta?.next_page === "string" ? body.meta.next_page : undefined;
  }
  return {
    source: "https://crates.io/api/v1/crates?sort=recent-downloads (crates.io API)",
    method: "top crates by recent (90-day) downloads",
    retrieved: today(),
    names: rankNames(entries, LIMITS["crates.io"].keep),
    targets: LIMITS["crates.io"].targets,
  };
}

async function collectNuget(client) {
  const index = await client.json("https://api.nuget.org/v3/index.json");
  const service = (index?.resources ?? []).find((resource) =>
    String(resource?.["@type"] ?? "").startsWith("SearchQueryService"),
  );
  const base = service?.["@id"];
  if (typeof base !== "string") throw new Error("NuGet: no SearchQueryService in the service index");
  const entries = [];
  for (let skip = 0; skip <= 3000; skip += 1000) {
    const body = await client.json(`${base}?q=&prerelease=false&semVerLevel=2.0.0&take=1000&skip=${skip}`);
    for (const item of Array.isArray(body?.data) ? body.data : []) {
      entries.push({ name: String(item?.id ?? "").toLowerCase(), count: Number(item?.totalDownloads) });
    }
  }
  return {
    source: `${base} (NuGet search service, from https://api.nuget.org/v3/index.json)`,
    method: "first 4,000 results of an empty query, ranked by totalDownloads",
    retrieved: today(),
    names: rankNames(entries, LIMITS.NuGet.keep),
    targets: LIMITS.NuGet.targets,
  };
}

function goProxyEscape(modulePath) {
  return modulePath.replace(/[A-Z]/g, (char) => `!${char.toLowerCase()}`);
}

async function verifyEach(names, exists) {
  const kept = [];
  for (const name of names) {
    try {
      if (await exists(name)) kept.push(name);
      else process.stderr.write(`dropped (not in the registry): ${name}\n`);
    } catch (error) {
      process.stderr.write(`dropped (${error.message}): ${name}\n`);
    }
  }
  return kept;
}

async function collectGo(client, options) {
  const seed = options.goList ? readListFile(options.goList) : GO_SEED;
  const unique = [...new Set(seed)];
  const kept = await verifyEach(unique, async (name) => {
    const response = await client.request(`https://proxy.golang.org/${goProxyEscape(name)}/@latest`);
    return response.ok;
  });
  return {
    source: options.goList
      ? `${path.basename(options.goList)} (list given with --go-list), checked against https://proxy.golang.org`
      : "curated seed list in scripts/gen-popular-packages.mjs (Go has no public download statistics), checked against https://proxy.golang.org",
    method: "every listed module that the Go module proxy resolves",
    retrieved: today(),
    names: kept.map((name) => name.toLowerCase()).slice(0, LIMITS.Go.keep),
    targets: LIMITS.Go.targets,
  };
}

async function collectMaven(client, options) {
  const seed = options.mavenList ? readListFile(options.mavenList) : MAVEN_SEED;
  const unique = [...new Set(seed)].filter((name) => /^[^:\s]+:[^:\s]+$/.test(name));
  const kept = await verifyEach(unique, async (name) => {
    const [group, artifact] = name.split(":");
    const url = `https://repo1.maven.org/maven2/${group.replace(/\./g, "/")}/${artifact}/maven-metadata.xml`;
    const response = await client.request(url, { method: "HEAD", headers: { accept: "*/*" } });
    return response.ok;
  });
  return {
    source: options.mavenList
      ? `${path.basename(options.mavenList)} (list given with --maven-list), checked against https://repo1.maven.org/maven2`
      : "curated seed list in scripts/gen-popular-packages.mjs (Maven Central has no public download statistics), checked against https://repo1.maven.org/maven2",
    method: "every listed groupId:artifactId that Maven Central has",
    retrieved: today(),
    names: kept.map((name) => name.toLowerCase()).slice(0, LIMITS.Maven.keep),
    targets: LIMITS.Maven.targets,
  };
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  const client = makeClient(options);
  // Keep the sections of a previous file for the ecosystems not refreshed.
  let previous = {};
  try {
    previous = JSON.parse(fs.readFileSync(options.out, "utf8")).ecosystems ?? {};
  } catch {
    previous = {};
  }
  const collectors = {
    npm: () => collectNpm(client, options),
    PyPI: () => collectPypi(client),
    "crates.io": () => collectCrates(client),
    NuGet: () => collectNuget(client),
    Go: () => collectGo(client, options),
    Maven: () => collectMaven(client, options),
  };
  const sections = {};
  for (const eco of ECOSYSTEMS) {
    if (!options.only.has(eco)) {
      if (previous[eco]) sections[eco] = previous[eco];
      continue;
    }
    process.stderr.write(`${eco}: collecting\n`);
    try {
      sections[eco] = await collectors[eco]();
      process.stderr.write(`${eco}: ${sections[eco].names.length} names\n`);
    } catch (error) {
      process.stderr.write(`${eco}: failed (${error.message})${previous[eco] ? "; previous list kept" : ""}\n`);
      if (previous[eco]) sections[eco] = previous[eco];
    }
  }
  fs.mkdirSync(path.dirname(options.out), { recursive: true });
  fs.writeFileSync(options.out, render(assemble(sections, today())));
  process.stderr.write(`wrote ${path.relative(process.cwd(), options.out)}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((error) => {
    process.stderr.write(`gen-popular-packages: ${error.message}\n`);
    process.exit(1);
  });
}
