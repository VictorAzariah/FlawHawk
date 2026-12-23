"""Configuration constants, API key metadata, and built-in wordlists."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, List, Tuple

THREADS_DEFAULT = 20
DOMAIN_CONCURRENCY_DEFAULT = 10
HTTP_TIMEOUT_DEFAULT = 12.0
DNS_TIMEOUT_DEFAULT = 3.0
RETRIES_DEFAULT = 2
HEAD_RETRY_TO_GET = True
MAX_PERMUTATION_BASE = 200
MAX_PERMUTATION_CANDIDATES = 15000

DEFAULT_RESOLVERS: List[str] = [
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9",
    "1.0.0.1",
]

IMAGE_VIDEO_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".tiff", ".tif",
    ".avif", ".css", ".woff", ".woff2", ".ttf", ".jfif",
    ".mp4", ".mov", ".avi", ".mkv", ".webm", ".flv", ".wmv", ".mpeg", ".mpg", ".3gp",
}

COMMONCRAWL_FALLBACK_INDICES: List[str] = [
    "CC-MAIN-2026-47-index",
    "CC-MAIN-2026-43-index",
    "CC-MAIN-2026-39-index",
    "CC-MAIN-2026-33-index",
    "CC-MAIN-2025-51-index",
]

# Maps internal key -> (CLI flag, environment variable, human label)
API_KEY_DEFINITIONS: Dict[str, Tuple[str, str, str]] = {
    "otx": ("--otx-key", "OTX_API_KEY", "AlienVault OTX"),
    "urlscan": ("--urlscan-key", "URLSCAN_API_KEY", "URLScan.io"),
    "shodan": ("--shodan-key", "SHODAN_API_KEY", "Shodan"),
    "securitytrails": ("--securitytrails-key", "SECURITYTRAILS_API_KEY", "SecurityTrails"),
    "virustotal": ("--virustotal-key", "VIRUSTOTAL_API_KEY", "VirusTotal v3"),
    "fullhunt": ("--fullhunt-key", "FULLHUNT_API_KEY", "FullHunt.io"),
    "binaryedge": ("--binaryedge-key", "BINARYEDGE_API_KEY", "BinaryEdge"),
    "chaos": ("--chaos-key", "CHAOS_API_KEY", "ProjectDiscovery Chaos"),
    "censys_token": ("--censys-token", "CENSYS_API_TOKEN", "Censys Platform PAT"),
    "censys_org_id": ("--censys-org-id", "CENSYS_ORG_ID", "Censys Organization ID"),
    "censys_id": ("--censys-id", "CENSYS_API_ID", "Censys API ID (legacy v2)"),
    "censys_secret": ("--censys-secret", "CENSYS_API_SECRET", "Censys API Secret (legacy v2)"),
    "zoomeye": ("--zoomeye-key", "ZOOMEYE_API_KEY", "ZoomEye"),
    "leakix": ("--leakix-key", "LEAKIX_API_KEY", "LeakIX"),
    "ipinfo": ("--ipinfo-token", "IPINFO_TOKEN", "IPinfo"),
    "github": ("--github-token", "GITHUB_TOKEN", "GitHub"),
    "gitlab": ("--gitlab-token", "GITLAB_TOKEN", "GitLab"),
    "hunter": ("--hunter-key", "HUNTER_API_KEY", "Hunter.io"),
}

_BASE_BUILTIN_WORDLIST: List[str] = [
    "www", "mail", "ftp", "admin", "api", "dev", "stage", "staging", "test", "portal",
    "vpn", "remote", "app", "mobile", "cdn", "static", "assets", "images", "img", "media",
    "docs", "help", "support", "blog", "shop", "store", "beta", "alpha", "demo", "old",
    "new", "v1", "v2", "v3", "api2", "api3", "internal", "intranet", "corp", "office",
    "git", "gitlab", "github", "jenkins", "jira", "confluence", "wiki", "monitor",
    "monitoring", "nagios", "zabbix", "grafana", "kibana", "elastic", "elasticsearch",
    "redis", "mysql", "db", "database", "smtp", "pop", "imap", "webmail", "mail2", "mx",
    "ns", "ns1", "ns2", "dns", "dns1", "dns2", "ldap", "ad", "dc", "proxy", "gateway",
    "firewall", "vpn2", "ssl", "secure", "cloud", "aws", "azure", "gcp", "k8s",
    "kubernetes", "docker", "ci", "cd", "build", "deploy", "prod", "production",
    "preprod", "uat", "qa", "sandbox", "local", "dev2", "test2", "login", "auth", "sso",
    "oauth", "web", "web2", "www2", "ftp2", "backup", "archive", "download", "upload",
    "files", "file", "s3", "storage", "bucket", "asset", "content", "delivery", "edge",
    "origin", "lb", "waf", "status", "health", "ping", "metrics", "logs", "log", "trace",
    "ws", "socket", "rtc", "stream", "video", "audio", "live", "chat", "push", "notify",
    "notification", "email", "newsletter", "crm", "erp", "billing", "payment", "pay",
    "checkout", "cart", "orders", "helpdesk", "service", "services", "catalog", "search",
    "analytics", "stats", "dashboard", "panel", "control", "manager", "console",
    "admin2", "superadmin", "uat2", "sit", "int", "integration", "preview", "review",
    "release", "canary", "experiment", "ab", "feature", "ops", "devops", "sre", "noc",
    "tech", "engineering", "platform", "core", "shared", "common", "global", "us",
    "eu", "ap", "uk", "ca", "au", "sg", "jp", "de", "fr", "br", "in", "cn", "ru",
    "east", "west", "north", "south", "central", "primary", "secondary", "dr", "ha",
    "cluster", "node", "worker", "master", "slave", "replica", "read", "write",
    "readreplica", "standby", "failover", "backup2", "restore", "report", "reporting",
    "data", "datadog", "sentry", "pagerduty", "opsgenie", "prometheus", "alertmanager",
    "vault", "secrets", "config", "cfg", "settings", "registry", "hub", "nexus",
    "artifactory", "sonar", "sonarqube", "code", "repo", "svn", "cvs", "hg", "mercurial",
    "review", "gerrit", "teamcity", "bamboo", "travis", "circle", "drone", "argocd",
    "flux", "spinnaker", "helm", "terraform", "ansible", "puppet", "chef", "salt",
    "consul", "etcd", "zookeeper", "kafka", "rabbitmq", "celery", "worker", "cron",
    "scheduler", "queue", "job", "jobs", "task", "tasks", "batch", "pipeline", "stream",
    "bus", "broker", "gateway2", "apigw", "apigw2", "graphql", "grpc", "rest", "soap",
    "wsdl", "swagger", "openapi", "docs2", "apidocs", "developer", "developers", "sdk",
    "sandbox2", "playground", "tryit", "studio", "workbench", "ide", "tools", "tooling",
    "infra", "infrastructure", "network", "networking", "security", "sec", "soc", "csirt",
    "abuse", "postmaster", "hostmaster", "webmaster", "noreply", "no-reply", "bounce",
    "info", "contact", "sales", "marketing", "hr", "finance", "legal", "compliance",
    "trust", "privacy", "gdpr", "ccpa", "dl", "cdn2", "media2", "upload2", "download2",
    "assets2", "static2", "img2", "thumb", "thumbnail", "resize", "crop", "transform",
    "video2", "audio2", "podcast", "radio", "tv", "news", "press", "investor", "ir",
    "careers", "jobs2", "talent", "recruit", "onboarding", "training", "learn",
    "education", "cert", "certification", "exam", "test2", "lab", "labs", "research",
    "rnd", "innovation", "hack", "pentest", "ctf", "security2", "appsec", "devsecops",
    "iam", "identity", "directory", "profile", "account", "accounts", "user", "users",
    "customer", "customers", "client", "clients", "partner", "partners", "vendor",
    "vendors", "supplier", "suppliers", "affiliate", "affiliates", "reseller",
    "marketplace", "exchange", "trading", "wallet", "crypto", "token", "nft", "web3",
    "iot", "embedded", "firmware", "update", "updates", "patch", "patches", "release2",
    "changelog", "status2", "uptime", "incident", "incidents", "runbook", "wiki2",
    "kb", "knowledgebase", "faq", "forum", "community", "social", "discord", "slack",
    "teams", "zoom", "meet", "video3", "conference", "webinar", "event", "events",
    "ticket", "tickets", "bookings", "reservations", "scheduler2", "calendar",
    "time", "timesheet", "expense", "invoice", "receipt", "payment2", "subscription",
    "billing2", "pricing", "quote", "estimate", "proposal", "contract", "agreement",
    "sign", "esign", "docusign", "adobe", "notary", "audit", "compliance2", "risk",
    "governance", "policy", "policies", "procedure", "procedures", "sop", "itsm",
    "cmdb", "asset2", "inventory", "procurement", "purchase", "vendor2", "supply",
    "logistics", "warehouse", "shipping", "delivery2", "tracking", "fulfillment",
]

# Extended high-signal enterprise, cloud, SaaS, DevOps, regional, and infra prefixes (~1,100+ total)
_EXTENDED_WORDLIST: List[str] = [
    # Core & Web infrastructure
    "w3", "ww1", "ww2", "ww3", "web1", "web3", "web4", "webapp", "webapps", "site", "sites",
    "home", "homepage", "landing", "main", "public", "ext", "external", "extranet", "dmz",
    "edge1", "edge2", "lb1", "lb2", "loadbalancer", "haproxy", "nginx", "apache", "traefik",
    "caddy", "envoy", "varnish", "fastly", "cloudflare", "akamai", "cloudfront", "cache",
    "cache1", "cache2", "static1", "cdn1", "cdn3", "cdn-assets", "media1", "assets1", "files1",
    "store1", "storage1", "storage2", "blob", "blobs", "objects", "object", "minio", "ceph",
    "nas", "san", "backup1", "backups", "bak", "old-www", "legacy", "archive1", "vault1",
    # Auth, Identity, Access & Admin
    "sso1", "idp", "saml", "oidc", "oauth2", "keycloak", "okta", "auth0", "cognito", "pingfed",
    "adfs", "radius", "tacacs", "kerberos", "cas", "duo", "mfa", "2fa", "totp", "passkey",
    "signin", "signon", "sign-in", "signup", "register", "forgot", "reset", "recovery",
    "pwd", "passwd", "manage", "management", "mgmt", "adm", "administrator", "sysadmin",
    "root", "controlpanel", "cpanel", "whm", "plesk", "webmin", "cockpit", "portainer",
    "rancher", "console1", "admin-portal", "admin-api", "staff", "employee", "employees",
    "partner-portal", "vendor-portal", "client-portal", "customer-portal", "member", "members",
    # APIs, Gateways & Microservices
    "api1", "api-v1", "api-v2", "api-v3", "api-dev", "api-stage", "api-staging", "api-prod",
    "api-test", "api-uat", "api-internal", "public-api", "private-api", "partner-api", "open-api",
    "openapi-ui", "redoc", "graph", "gql", "graphiql", "playground-api", "ws1", "wss",
    "websocket", "websockets", "grpc1", "rpc", "jsonrpc", "xmlrpc", "webhook", "webhooks",
    "callback", "callbacks", "hooks", "events", "ingest", "telemetry", "collector", "beacon",
    "metrics1", "stats1", "track", "tracker", "pixel", "analytics1", "bi", "tableau", "looker",
    "metabase", "superset", "powerbi", "redash", "airflow", "prefect", "dagster", "dbt",
    "spark", "hadoop", "hive", "presto", "trino", "flink", "snowflake", "bigquery", "redshift",
    # Dev, QA, Staging & CI/CD
    "dev1", "dev3", "dev-api", "dev-app", "dev-web", "dev-portal", "development", "develop",
    "stage1", "stage2", "staging1", "staging2", "staging-api", "staging-app", "staging-web",
    "qa1", "qa2", "qa-api", "qa-app", "uat1", "uat-api", "uat-app", "sit1", "perf", "load",
    "stress", "benchmark", "mock", "sandbox1", "playground1", "demo1", "demo2", "trial",
    "poc", "prototype", "beta1", "alpha1", "nightly", "canary1", "next", "v4", "v5", "v0",
    "git1", "gitlab1", "gitea", "gogs", "bitbucket", "stash", "codecommit", "azuredevops",
    "tfs", "jenkins1", "jenkins2", "ci1", "cd1", "runner", "runners", "actions", "build1",
    "builder", "builds", "artifacts", "artifact", "packages", "pkg", "npm", "pypi", "maven",
    "gradle", "nuget", "docker-registry", "registry1", "harbor", "acr", "ecr", "gcr", "ghcr",
    "quay", "jfrog", "sonar1", "checkmarx", "snyk", "veracode", "fortify", "dependency",
    "sentry1", "bugsnag", "rollbar", "crashlytics", "jaeger", "zipkin", "tempo", "loki",
    "splunk", "graylog", "fluentd", "logstash", "kibana1", "opensearch", "elastic1",
    # Cloud, Containers & Infra
    "aws1", "s3-us", "s3-eu", "ec2", "ecs", "eks", "lambda", "cloudfront1", "route53",
    "azure1", "aks", "az", "gcp1", "gke", "cloudrun", "k8s-api", "k8s-dash", "kube", "kube-api",
    "openshift", "ocp", "nomad", "mesos", "swarm", "istio", "linkerd", "kong", "apigee",
    "tyk", "mulesoft", "boomi", "workato", "n8n", "zapier", "temporal", "cadence",
    "ansible1", "awx", "tower", "terraform1", "tfe", "pulumi", "vault1-ui", "consul1",
    "vm", "vms", "esxi", "vcenter", "vsphere", "proxmox", "kvm", "xen", "ilo", "idrac",
    "ipmi", "bmc", "oob", "kvm1", "hyperv", "citrix", "xenapp", "xendesktop", "horizon",
    "vdi", "rdp", "rdweb", "ts", "terminal", "citrix1", "netscaler", "f5", "bigip",
    # VPN, Network, Remote Access & Bastions
    "vpn1", "vpn3", "vpn-us", "vpn-eu", "vpn-uk", "vpn-ap", "sslvpn", "openvpn", "wireguard",
    "wg", "ipsec", "ikev2", "anyconnect", "cisco", "fortinet", "fortigate", "paloalto",
    "globalprotect", "gp", "pulse", "juniper", "checkpoint", "sonicwall", "sophos", "meraki",
    "bastion", "jump", "jumpbox", "jumphost", "ssh", "sftp", "scp", "ftps", "ftpes",
    "fileserver", "webdav", "nextcloud", "owncloud", "sharepoint", "onedrive", "box", "dropbox",
    "router", "gw", "gw1", "gw2", "nat", "bgp", "asn", "peering", "noc1", "speedtest",
    "ntp", "ntp1", "ntp2", "time1", "syslog", "snmp", "netflow", "mrtg", "cacti", "librenms",
    "observium", "prtg", "solarwinds", "icinga", "sensu", "uptime1", "pingdom", "statuspage",
    # Mail & Messaging
    "mail1", "mail3", "mail4", "mx1", "mx2", "mx3", "mx4", "smtp1", "smtp2", "relay",
    "mailrelay", "outbound", "inbound", "pop3", "imap4", "exchange", "owa", "autodiscover",
    "lyncdiscover", "sip", "sip1", "voip", "pbx", "asterisk", "freeswitch", "webrtc", "turn",
    "stun", "xmpp", "jabber", "matrix", "mattermost", "rocketchat", "zulip", "irc",
    "listserv", "lists", "mailman", "newsletter1", "marketing-mail", "bounce1", "track-mail",
    "dmarc", "spf", "dkim", "mta-sts", "openpgpkey",
    # DNS & Certificates
    "ns3", "ns4", "ns5", "dns3", "dns4", "doh", "dot", "dnssec", "bind", "unbound",
    "powerdns", "pdns", "coredns", "acme", "ca", "pki", "crl", "ocsp", "certs", "cert",
    "tls", "ssl1", "letsencrypt", "vault-pki",
    # Databases & Message Queues
    "db1", "db2", "db3", "db-prod", "db-dev", "db-stage", "sql", "mssql", "mysql1", "mariadb",
    "pg", "postgres", "postgresql", "pgadmin", "phpmyadmin", "pma", "adminer", "mongo",
    "mongodb", "compass", "redis1", "redis-cluster", "memcached", "couchdb", "cassandra",
    "clickhouse", "influx", "influxdb", "timescale", "neo4j", "dynamo", "cosmos", "rds",
    "kafka1", "kafkaconnect", "schema-registry", "rabbitmq1", "amqp", "activemq", "nats",
    "pulsar", "sqs", "sidekiq", "flower", "resque", "hangfire",
    # Business Apps: CMS, CRM, ERP, HR, Finance, Support
    "cms", "wp", "wordpress", "drupal", "joomla", "magento", "shopify", "woocommerce",
    "prestashop", "opencart", "ghost", "strapi", "directus", "contentful", "sanity", "prismic",
    "crm1", "salesforce", "hubspot", "zendesk", "freshdesk", "intercom", "helpscout", "kayako",
    "osticket", "servicedesk", "jira1", "jira-servicedesk", "confluence1", "redmine", "youtrack",
    "asana", "trello", "notion", "coda", "linear", "shortcut", "gitlab-pages", "pages",
    "erp1", "sap", "netsuite", "odoo", "workday", "bamboohr", "greenhouse", "lever", "ashby",
    "payroll", "benefits", "intranet1", "wiki1", "docs1", "manual", "manuals", "handbook",
    "kb1", "faq1", "training1", "lms", "moodle", "canvas", "blackboard", "academy",
    # E-commerce, Billing & Fintech
    "shop1", "storefront", "catalog1", "inventory1", "cart1", "pay1", "payments", "payout",
    "payouts", "stripe", "paypal", "adyen", "braintree", "billing1", "invoices", "subscriptions",
    "wallet1", "wallets", "ledger", "treasury", "fx", "kyc", "aml", "fraud", "risk1",
    "compliance1", "pci", "sox", "iso", "auditor", "legal1", "contracts", "esign1",
    # Security, Bug Bounty & Testing
    "sec1", "security1", "infosec", "appsec1", "netsec", "redteam", "blueteam", "purple",
    "threat", "intel", "ti", "siem", "soar", "edr", "mdm", "uem", "intune", "jamf",
    "kandji", "wsus", "sccm", "defender", "crowdstrike", "sentinelone", "bugbounty", "bounty",
    "vdp", "disclosure", "pentest1", "scan", "scanner", "nessus", "qualys", "openvas",
    "burp", "zap", "nuclei", "ctf1", "wargame",
    # Mobile, IoT & Embedded
    "m", "mobile1", "ios", "android", "apk", "ipa", "app1", "app2", "apps", "appstore",
    "deeplink", "links", "go", "short", "url", "t", "bitly", "qr", "iot1", "mqtt",
    "broker1", "ota", "telemetry1", "device", "devices", "sensor", "sensors", "edge-gw",
    "firmware1", "fleet", "telematics", "scada", "ics", "plc",
    # Regions, Envs & Numbered Servers
    "us-east", "us-west", "us-central", "eu-west", "eu-central", "eu-north", "ap-south",
    "ap-east", "ap-northeast", "ap-southeast", "ca-central", "sa-east", "me-south", "af-south",
    "emea", "apac", "latam", "na", "nam", "uk1", "de1", "fr1", "nl", "ch", "se", "no",
    "fi", "dk", "pl", "es", "it", "pt", "ie", "sg1", "jp1", "kr", "tw", "hk", "id",
    "my", "th", "vn", "ph", "nz", "ae", "sa", "za", "mx", "ar", "cl", "co",
    "dc1", "dc2", "dc3", "nyc", "iad", "ord", "dfw", "lax", "sfo", "sea", "atl", "mia",
    "lon", "lhr", "fra", "ams", "par", "cdg", "sin", "hnd", "nrt", "syd", "yyz", "bom",
    "srv1", "srv2", "srv3", "srv4", "host1", "host2", "node1", "node2", "node3", "node4",
    "box1", "box2", "vm1", "vm2", "pod1", "pod2", "app01", "app02", "web01", "web02",
    "db01", "db02", "api01", "api02", "mail01", "mail02", "ns01", "ns02", "dc01", "dc02",
    "vpn01", "vpn02", "fw1", "fw2", "lb01", "lb02", "proxy01", "gw01", "gw02",
    # Common Business Function Portals
    "investor", "investors", "shareholders", "media-center", "newsroom", "pressroom",
    "blog1", "community1", "forum1", "support1", "helpcenter", "feedback", "ideas",
    "roadmap", "status-api", "partner", "affiliate", "reseller1", "marketplace1", "store-api",
    "affiliate-api", "developer1", "devportal", "sandbox-api", "docs-api", "sdk-docs",
    "download1", "downloads1", "releases", "repo1", "mirrors", "mirror", "dist", "cdn-eu",
    "cdn-us", "cdn-ap", "uploads1", "static-assets", "media-assets", "img1", "video1",
    "live1", "stream1", "vod", "hls", "rtmp", "studio1", "chat1", "bot", "bots", "ai",
    "llm", "ml", "inference", "vector", "rag", "agent", "agents", "copilot", "assistant",
    "search1", "solr", "algolia", "meilisearch", "typesense", "autocomplete", "suggest",
    "geo", "maps", "location", "weather", "translate", "ocr", "pdf", "export", "import",
    "reports1", "dashboard1", "dash", "overview", "home1", "welcome", "start", "launch",
    "promo", "campaign", "campaigns", "ads", "adserver", "offers", "deals", "loyalty",
    "rewards", "referral", "referrals", "invite", "invites", "join", "apply", "careers1",
    "jobs1", "alumni", "interns", "board", "exec", "leadership", "ethics", "whistleblower",
    "hotline", "sustainability", "esg", "charity", "foundation", "labs1", "research1",
    "innovation1", "ventures", "corp1", "corporate", "hq", "branch", "regional", "global1",
    "internal-api", "internal-app", "intranet-old", "legacy-api", "legacy-app", "v1-api",
    "v2-api", "rest-api", "graphql-api", "admin-v2", "cms-admin", "portal-admin", "ops-admin",
]

BUILTIN_WORDLIST: List[str] = list(dict.fromkeys(_BASE_BUILTIN_WORDLIST + _EXTENDED_WORDLIST))

SENSITIVE_KEYWORDS = [
    ".env", "wp-config", "config.php", ".git", "id_rsa", "web.config", "backup",
    ".sql", ".zip", "pass", "cred", "credentials", "password", "passwd", "shadow",
    ".htpasswd", "docker-compose.yml", "kubeconfig", "api", "user",
]

SENSITIVE_PATH_COMPONENTS = [
    "admin", "login", "config", "backup", "db", ".git", ".env", "wp-admin",
    "auth", "token", "user", "database",
]


def resolve_api_keys(args) -> Dict[str, str]:
    """Collect API keys from CLI args (precedence) or environment variables."""
    attr_map = {
        "otx": "otx_key",
        "urlscan": "urlscan_key",
        "shodan": "shodan_key",
        "securitytrails": "securitytrails_key",
        "virustotal": "virustotal_key",
        "fullhunt": "fullhunt_key",
        "binaryedge": "binaryedge_key",
        "chaos": "chaos_key",
        "censys_token": "censys_token",
        "censys_org_id": "censys_org_id",
        "censys_id": "censys_id",
        "censys_secret": "censys_secret",
        "zoomeye": "zoomeye_key",
        "leakix": "leakix_key",
        "ipinfo": "ipinfo_token",
        "github": "github_token",
        "gitlab": "gitlab_token",
        "hunter": "hunter_key",
    }
    keys: Dict[str, str] = {}
    for key_name, (_, env_name, _) in API_KEY_DEFINITIONS.items():
        attr_name = attr_map[key_name]
        cli_val = getattr(args, attr_name, "") if args is not None else ""
        keys[key_name] = (cli_val or os.getenv(env_name, "") or "").strip()
    if not keys.get("censys_token"):
        keys["censys_token"] = (os.getenv("CENSYS_PAT", "") or os.getenv("CENSYS_PERSONAL_ACCESS_TOKEN", "")).strip()
    if not keys.get("censys_org_id"):
        keys["censys_org_id"] = (os.getenv("CENSYS_ORGANIZATION_ID", "") or "").strip()
    return keys


def get_wordlist_search_paths() -> List[Path]:
    """Return cross-platform candidate directories for wordlists and resolvers."""
    paths: List[Path] = [
        Path.cwd() / "wordlists",
        Path.home() / ".endpointgalaxy" / "wordlists",
    ]
    if os.name == "nt":
        local_app = os.getenv("LOCALAPPDATA", "")
        if local_app:
            paths.append(Path(local_app) / "endpointgalaxy" / "wordlists")
    else:
        paths.extend([
            Path("/usr/share/endpointgalaxy"),
            Path("/usr/share/seclists/Discovery/DNS"),
            Path("/usr/local/share/endpointgalaxy"),
        ])
    return paths


def get_managed_tools_dir() -> Path:
    """Return cross-platform application-managed directory for optional external binaries."""
    env_dir = (os.getenv("ENDPOINTGALAXY_TOOLS_DIR", "") or "").strip()
    if env_dir:
        return Path(env_dir).expanduser().resolve()
    if os.name == "nt":
        local_app = os.getenv("LOCALAPPDATA", "")
        if local_app:
            return Path(local_app) / "endpointgalaxy" / "tools"
    return Path.home() / ".endpointgalaxy" / "tools"
