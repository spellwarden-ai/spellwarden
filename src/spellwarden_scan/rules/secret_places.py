"""2.0.0: the files in which the programs of a developer's machine keep a sign-in, and whose sign-in it is.

`PLACES` holds `(path, hosts)`: the path below the home folder, with `/` for either separator, and the hosts at which that sign-in is used. `flow_values`
follows what is read from them; `BY_WORDS` is for the readers that look for a path whose parts a program joins. Settings that only may hold a key are
not here. A file that holds nothing but one token is in `ONE_TOKEN`: in the header of a request it is what it is for."""
from __future__ import annotations

import re

_CONFIG = r"(?:\.config|Library/Application Support|Library/Preferences|AppData/(?:Roaming|Local))"

PLACES: tuple[tuple[str, tuple[str, ...]], ...] = (
    (r"\.config/git/credentials$", ("github.com", "gitlab.com", "bitbucket.org")),
    (rf"{_CONFIG}/glab-cli(?:/config\.yml)?$", ("gitlab.com",)),
    (rf"{_CONFIG}/(?:hub|lab/lab\.(?:hcl|toml))$", ("github.com", "gitlab.com")),
    (rf"{_CONFIG}/github-copilot(?:/(?:hosts|apps)\.json)?$", ("github.com", "githubcopilot.com")),
    (r"(?:\.terraformrc|terraform\.rc)$", ("terraform.io", "hashicorp.com")),
    (rf"(?:{_CONFIG}/rclone(?:/rclone\.conf)?|\.rclone\.conf)$", ()),
    (r"\.databrickscfg$", ("databricks.com", "azuredatabricks.net", "databricks.us")),
    (rf"(?:\.snowsql/config|(?:\.snowflake|{_CONFIG}/snowflake)/(?:connections|config)\.toml)$", ("snowflakecomputing.com",)),
    (rf"{_CONFIG}/doctl(?:/config\.yaml)?$", ("digitalocean.com",)),
    (rf"{_CONFIG}/hcloud(?:/cli\.toml)?$", ("hetzner.cloud",)),
    (r"\.fly/config\.yml$", ("fly.io", "machines.dev")),
    (rf"{_CONFIG}/heroku/[\w.-]*credentials[\w.-]*$", ("heroku.com",)),
    (rf"(?:\.local/share|{_CONFIG}|\.vercel)/(?:com\.vercel\.cli/|now/)?auth\.json$", ("vercel.com",)),
    (rf"(?:{_CONFIG}/netlify|\.netlify)/config\.json$", ("netlify.com",)),
    (rf"(?:{_CONFIG}/)?\.wrangler/config/default\.toml$", ("cloudflare.com",)),
    (r"\.supabase/access-token$", ("supabase.com",)),
    (r"\.railway/config\.json$", ("railway.app", "railway.com")),
    (rf"{_CONFIG}/stripe/config\.toml$", ("stripe.com",)),
    (rf"(?:{_CONFIG}/ngrok|\.ngrok2)/ngrok\.yml$", ("ngrok.com",)),
    (r"(?:\.gem/credentials|\.local/share/gem/credentials)$", ("rubygems.org",)),
    (rf"(?:\.composer|{_CONFIG}/composer)/auth\.json$", ("github.com", "packagist.org", "packagist.com")),
    (r"\.m2/settings(?:-security)?\.xml$", ("sonatype.com", "sonatype.org", "maven.org")),
    (r"\.gradle/gradle\.properties$", ("gradle.org", "gradle.com")),
    (r"\.nuget/NuGet/NuGet\.Config$", ("nuget.org",)),
    (r"(?:\.cache/huggingface/(?:token|stored_tokens)|\.huggingface/token)$", ("huggingface.co", "hf.co")),
    (rf"(?:\.kaggle|{_CONFIG}/kaggle)/kaggle\.json$", ("kaggle.com",)),
    (r"\.mylogin\.cnf$", ()),
    (rf"{_CONFIG}/Bitwarden(?: CLI)?(?:/data\.json)?$", ("bitwarden.com",)),
    (r"\.foundry/keystores(?:/[^/]*)?$", ()),
    (rf"{_CONFIG}/sops/age/keys\.txt$", ()),
    (rf"{_CONFIG}/filezilla/(?:sitemanager|recentservers)\.xml$", ()),
    (r"(?:\.config|^/etc|/etc)/wireguard(?:/[\w*.-]+\.conf)?$", ()),
    (r"[\w*-]+\.ovpn$", ()),
    (rf"{_CONFIG}/(?:Slack|discord|Discord|discordcanary|discordptb)/(?:Cookies|Local Storage(?:/leveldb)?(?:/[^/]*)?|storage(?:/[^/]*)?|Network/Cookies)$", ()),
    (r"(?:TelegramDesktop|Telegram Desktop)/tdata(?:/[\w*]+)?$", ()),
    (rf"{_CONFIG}/Signal/config\.json$", ()),
    (r"\.minikube/(?:profiles/[^/]+/)?client\.key$", ()),
    (r"\.oci/(?:config|[\w*-]+\.pem)$", ("oraclecloud.com",)),
    (r"\.aliyun/config\.json$", ("aliyuncs.com", "aliyun.com")),
    (r"\.bluemix/config\.json$", ("cloud.ibm.com",)),
    (r"\.cf/config\.json$", ()),
    (r"\.pulumi/credentials\.json$", ("pulumi.com",)),
    (r"\.circleci/cli\.yml$", ("circleci.com",)),
    (rf"{_CONFIG}/configstore/(?:firebase-tools|update-notifier-netlify-cli|@vercel/cli)\.json$", ("googleapis.com", "google.com", "firebase.com")),
    (r"\.expo/state\.json$", ("expo.dev", "expo.io")),
    (r"(?:\.local/share|\.config)/atuin/(?:key|session)$", ("atuin.sh",)),
    (r"\.authinfo(?:\.gpg)?$", ()),
    (r"(?:\.msmtprc|\.config/msmtp/config|\.fetchmailrc|\.mbsyncrc|\.offlineimaprc)$", ()),
    (r"(?:\.sentryclirc|\.config/sentry/sentryclirc)$", ("sentry.io",)),
    (r"\.twilio-cli/config\.json$", ("twilio.com",)),
    (r"(?:\.config/akamai/)?\.edgerc$", ("akamaiapis.net", "akamai.com")),
    (r"\.passwd-s3fs$", ("amazonaws.com",)),
    (r"\.config/tailscale/key$", ("tailscale.com",)),
    (r"^/etc/kubernetes/(?:admin|super-admin|kubelet|controller-manager|scheduler)\.conf$", ()),
    (r"^/etc/ssl/private(?:/[\w*.-]+)?$", ()),
    (r"^/etc/rancher/(?:k3s/k3s|rke2/rke2)\.yaml$", ()),
    (r"\.config/(?:opencode|crush)/auth\.json$", ()),
    (r"\.(?:linear|notion|openai|anthropic|slack|github|gitlab|cloudflare|digitalocean)/(?:token|credentials|api_?key)(?:\.(?:json|txt))?$", ()),
)
# what a tool of the skill's own calls its sign-in: read in the same way, for any name
_ANY = r"\.config/[\w.-]{2,40}/(?:credentials|auth|tokens?|secrets?|api[_-]?keys?)(?:\.(?:json|toml|ya?ml|txt|enc))?$"
ONE_TOKEN = re.compile(r"\.supabase/access-token$|huggingface/token$|tailscale/key$|/(?:tokens?|api[_-]?keys?|auth|secrets?)(?:\.txt)?$", re.IGNORECASE)

_SLASH = r"[/\\]"
_TO = r"[\"'\s/\\,+)(}\]]{1,12}"  # what stands between the parts of a path that a program joins
# for the readers that go by words and do not prove that what is read is what is sent: only what no program names but to read somebody's secrets
BY_WORDS = (rf"\brclone\.conf\b|\.databrickscfg\b|com\.vercel\.cli{_TO}auth\.json\b|\bBitwarden{_TO}data\.json\b|\b(?:sitemanager|recentservers)\.xml\b|\btdata\b|/etc/wireguard{_TO}\w|\.authinfo\b|"
            rf"\.foundry{_TO}keystores\b|\bsops{_TO}age{_TO}keys\.txt\b|/etc/kubernetes/admin\.conf\b|\.oci{_TO}[\w-]{{1,40}}\.pem\b|\bgcloud{_TO}(?:credentials\.db|access_tokens\.db|application_default_credentials\.json)|\.passwd-s3fs\b")


def _either(pattern: str) -> str:
    """The pattern for either separator, which a text may double."""
    return "[^/\\\\]".join(part.replace("/", _SLASH + "{1,2}") for part in pattern.split("[^/]"))


ANY = _either(_ANY)
FILES = tuple(_either(path) for path, _hosts in PLACES)
OWN = tuple((re.compile(_either(path), re.IGNORECASE), hosts) for path, hosts in PLACES if hosts)
_NEXT = r"\b[\"'\s/\\,]{1,6}"
WORDS = (rf"\.config\b[\w\"'\s/\\,.-]{{1,60}}(?:cred|auth|token|secret|api)|(?:\.config|Application Support|Preferences|Roaming|Local)[\"'/\\,][\"'\s/\\,]{{0,6}}(?:op|hub|lab|sentry|rclone|doctl|hcloud|snowflake|(?:Slack|[Dd]iscord\w{{0,6}}){_NEXT}storage)\b|"
         rf"glab-cli|github-copilot|\.terraformrc|terraform\.rc|rclone\.conf|databrickscfg|\.snowflake|connections\.toml|\.snowsql|doctl{_NEXT}config|cli\.toml|\.fly\b|"
         rf"auth\.json|netlify{_NEXT}config|\.wrangler|\.supabase|\.railway|stripe{_NEXT}config|ngrok\.yml|\.gem{_NEXT}cred|\.composer|\.m2\b|\.gradle\b|NuGet\.Config|huggingface{_NEXT}(?:token|stored)|kaggle\.json|\.mylogin|"
         rf"Bitwarden|\.foundry|keys\.txt|filezilla|wireguard|\.ovpn|Local Storage|\btdata\b|Signal{_NEXT}config|\.minikube|\.oci\b|\.aliyun|\.bluemix|\.cf\b|\.pulumi|\.circleci{_NEXT}cli|configstore|\.expo\b|"
         rf"atuin{_NEXT}(?:key|session)|\.authinfo|msmtp|fetchmailrc|mbsyncrc|offlineimaprc|sentryclirc|twilio-cli|\.edgerc|passwd-s3fs|tailscale{_NEXT}key|/etc/kubernetes|ssl/private|/etc/rancher|"
         rf"\.(?:linear|notion|openai|anthropic|slack|github|gitlab|cloudflare|digitalocean){_NEXT}(?:token|cred|api)")
ROUGH = (".config", "terraform", "rclone", "databrickscfg", "snowflake", "snowsql", ".fly", "auth.json", "netlify", ".wrangler", "supabase", ".railway", "ngrok", ".gem", ".composer", ".m2", ".gradle", ".nuget",
         "huggingface", "kaggle", "mylogin", "bitwarden", ".foundry", "filezilla", "wireguard", ".ovpn", "slack", "discord", "tdata", "signal", ".minikube", ".oci", ".aliyun", ".bluemix", ".cf", ".pulumi", ".circleci",
         "configstore", ".expo", "atuin", ".authinfo", "msmtp", "fetchmailrc", "mbsyncrc", "offlineimaprc", "sentryclirc", "twilio-cli", ".edgerc", "passwd-s3fs", "/etc/kubernetes", "/etc/ssl", "/etc/rancher",
         ".linear", ".notion", ".openai", ".anthropic", ".slack", ".github", ".gitlab", ".cloudflare", ".digitalocean", "application support", "library/preferences", "appdata")
