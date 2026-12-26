"""2.0.0: the names SW-DEP-003 compares with, made by scripts/update_popular_names.py on 2026-12-26.

`POPULAR`: the most downloaded packages of each registry. `KNOWN`: other widely used packages whose name is one slip from one
of those, which are therefore never reported. PyPI: its public download logs. npm: the package npm-high-impact (MIT,
(c) Titus Wormer)."""

POPULAR = {
    "PyPI": frozenset("""
boto3 packaging typing-extensions certifi urllib3 charset-normalizer requests cryptography pyyaml pluggy pygments
python-dateutil pycparser pydantic pydantic-core setuptools click numpy anyio annotated-types typing-inspection pytest
botocore iniconfig attrs httpx markupsafe httpcore protobuf s3transfer python-dotenv pyjwt pandas starlette
opentelemetry-api platformdirs jinja2 uvicorn rpds-py pillow jsonschema tzdata pathspec referencing filelock jmespath
jsonschema-specifications fsspec aiobotocore markdown-it-py tomlkit multidict mdurl aiohttp propcache annotated-doc
websockets fastapi frozenlist sniffio aiosignal googleapis-common-protos aiohappyeyeballs pydantic-settings python-multipart
pyasn1 wrapt google-auth trove-classifiers sqlalchemy greenlet jiter tenacity truststore httpx2 httpcore2 pyarrow hatchling
pyparsing pyasn1-modules scipy importlib-metadata regex wheel watchfiles grpcio-status psutil grpcio openai soupsieve
openpyxl et-xmlfile google-api-core coverage opentelemetry-semantic-conventions sse-starlette distro opentelemetry-sdk
beautifulsoup4 shellingham mypy-extensions typer docstring-parser dnspython huggingface-hub cachetools wcwidth colorama
proto-plus editables uvloop pytest-asyncio defusedxml tomli opentelemetry-proto httptools networkx requests-oauthlib
more-itertools fonttools virtualenv oauthlib exceptiongroup pytest-cov opentelemetry-exporter-otlp-proto-common
sortedcontainers redis hf-xet werkzeug distlib psycopg2-binary msgpack alembic opentelemetry-exporter-otlp-proto-http
tiktoken threadpoolctl prompt-toolkit scikit-learn requests-toolbelt cloudpickle tokenizers orjson email-validator httpx-sse
itsdangerous pytest-xdist psycopg pypdf execnet tabulate psycopg-binary isodate anthropic joblib python-discovery matplotlib
nodeenv hpack zstandard hyperframe pyopenssl tzlocal kiwisolver google-cloud-core azure-core ruamel-yaml
opentelemetry-instrumentation websocket-client pynacl contourpy chardet bcrypt flask cycler keyring langchain
jaraco-functools google-cloud-storage jaraco-classes google-crc32c prometheus-client jeepney blinker sympy
google-cloud-bigquery secretstorage jaraco-context google-genai xlsxwriter librt mpmath google-resumable-media identify
langchain-core pre-commit jsonpointer narwhals decorator xxhash gitpython grpcio-tools docker asgiref sentry-sdk pymupdf
authlib deprecated docutils traitlets backoff webencodings smmap asn1crypto asyncpg joserfc ptyprocess uritemplate gitdb
rapidfuzz azure-identity opentelemetry-util-http aiofiles flatbuffers pexpect python-docx google-api-python-client
msal-extensions playwright onnxruntime jsonpatch google-auth-httplib2 httplib2 mcp-types fastjsonschema executing sqlparse
tornado pytest-json-ctrf opentelemetry-exporter-otlp-proto-grpc babel google-auth-oauthlib structlog griffelib gunicorn
pytest-timeout async-timeout black tinycss2 markdown grpc-google-iam-v1 pyzmq ipython parso transformers brotli pypdfium2
asttokens paramiko xmltodict snowflake-connector-python matplotlib-inline litellm pure-eval azure-storage-blob beartype
reportlab python-pptx ast-serialize stack-data aioitertools pyproject-hooks watchdog cyclopts cachecontrol build
python-json-logger jsonref pathable jsonschema-path jupyter-core pyperclip nbformat multiprocess debugpy isort
opentelemetry-exporter-otlp-common rich-rst langsmith py-key-value-aio types-pyyaml croniter google-cloud-aiplatform sqlglot
pytest-mock marshmallow cython jupyter-client slack-sdk fastuuid safetensors setuptools-scm duckdb fastmcp nest-asyncio
awswrangler awscli uuid-utils poetry-core databricks-sdk loguru uncalled-for typedload opentelemetry-instrumentation-asgi
fastmcp-slim aiofile opentelemetry-exporter-http-transport opentelemetry-instrumentation-fastapi tomli-w kubernetes pymysql
openapi-pydantic pycryptodome vcs-versioning pytokens types-requests argon2-cffi-bindings ghapi aiosqlite semver termcolor
text-unidecode argon2-cffi opentelemetry-instrumentation-requests rfc3339-validator python-slugify mdit-py-plugins cbor2
shapely graphql-core faker ipython-pygments-lexers types-protobuf pymongo mistune pdfminer-six mccabe deprecation hypothesis
wsproto bleach invoke typing-inspect requests-file linkify-it-py llvmlite numba polars arrow toolz datasets ruamel-yaml-clib
responses typeguard importlib-resources ipykernel scramp opentelemetry-instrumentation-httpx langchain-protocol markdownify
argcomplete jsonpath-ng durationpy opentelemetry-exporter-otlp psycopg2 opencv-python-headless polars-runtime-32 nbclient
torch pdfplumber smart-open nbconvert antlr4-python3-runtime pycodestyle botocore-stubs google-cloud-secret-manager textual
cssselect2 pydantic-extra-types psycopg-pool deepdiff pandocfilters plotly jupyterlab-pygments backports-zstd langgraph
bracex pendulum types-s3transfer installer requests-aws4auth wcmatch langgraph-sdk click-plugins ormsgpack pymupdf4llm
msrest datadog langgraph-checkpoint pycryptodomex dulwich redshift-connector kombu pyright langgraph-prebuilt types-toml
zope-interface billiard pyflakes pg8000 humanize grpclib celery click-repl pymupdf-layout aiohttp-retry django pkginfo
click-didyoumean semantic-version absl-py humanfriendly dataclasses-json tree-sitter types-certifi pyspark boolean-py
simplejson license-expression modal flask-cors json5 ijson google-cloud-resource-manager synchronicity stripe portalocker
colorlog prettytable posthog future triton webcolors pygithub boto3-stubs orderly-set cyclonedx-python-lib confluent-kafka
packageurl-python temporalio rich-toolkit fastapi-cli phonenumbers py-serializable imageio ddtrace filetype thrift pysocks
opentelemetry-instrumentation-threading isoduration langchain-openai pytest-rerunfailures fakeredis dateparser poetry
google-cloud-pubsub nvidia-nccl-cu13 azure-keyvault-secrets nexus-rpc freezegun bytecode crashtest uri-template olefile
pyphen types-python-dateutil peewee nest-asyncio2 flake8 ecdsa altair apscheduler limits zopfli pip-requirements-parser
weasyprint json-repair astroid tldextract inflection async-lru langchain-text-splitters envier rfc3986-validator pgvector
coloredlogs pyotp pylint mypy-boto3-s3 statsmodels pydyf agent-client-protocol strands-agents pip-api testcontainers libcst
msgspec pymssql opentelemetry-instrumentation-logging graphviz databricks-sql-connector pip-audit qrcode backports-tarfile
grimp entrypoints widgetsnbextension opensearch-py omegaconf amazon-ion cattrs jupyterlab-widgets azure-common
claude-agent-sdk opentelemetry-instrumentation-sqlalchemy tinyhtml5 stevedore ipywidgets patsy lazy-loader curl-cffi
setproctitle pycountry pytest-split hiredis pbs-installer jupyter-server cuda-bindings send2trash
opentelemetry-instrumentation-dbapi google-cloud-firestore google-cloud-appengine-logging fastapi-cloud-cli ml-dtypes
types-awscrt lazy-object-proxy elasticsearch rignore genai-prices aioboto3 import-linter logfire-api findpython
cuda-pathfinder google-cloud-logging pytest-runner opencv-python google-cloud-audit-log pydantic-ai-slim soundfile fastar
outcome passlib pydantic-graph rfc3987-syntax gspread terminado fpdf2 jupyterlab langchain-google-vertexai snowballstemmer
clickhouse-connect fastavro jupyter-events jupyter-server-terminals opentelemetry-instrumentation-wsgi xgboost partd strenum
click-option-group locket cramjam python-jose graphql-relay pyroaring postgrest respx realtime storage3 graphene supabase
jupyterlab-server pillow-heif seaborn holidays notebook scikit-image unidiff nvidia-cudnn-cu13 notebook-shim uc-micro-py
langfuse opentelemetry-instrumentation-urllib3 overrides bandit sentencepiece pyodbc py-partiql-parser nodejs-wheel-binaries
jupyter-lsp pytesseract selenium opentelemetry-instrumentation-django langchain-community nvidia-cublas ujson db-dtypes
djangorestframework gcsfs inflect supabase-auth pybreaker boltons supabase-functions html5lib unidecode
opentelemetry-instrumentation-psycopg2 bidict mlflow-skinny nvidia-nvjitlink mashumaro strictyaml appdirs aenum questionary
sqlmodel nvidia-nvshmem-cu13 nvidia-nccl-cu12 events ninja gevent cuda-toolkit nvidia-cufft yamllint nvidia-cusolver
nvidia-cuda-nvrtc tifffile nvidia-cusparse types-pytz mysql-connector-python diff-cover diskcache simple-websocket
cloudpathlib nvidia-cuda-runtime oauth2client tblib awscrt nvidia-cuda-cupti delta-spark python-engineio
nvidia-cusparselt-cu13 python-socketio dbt-adapters opentelemetry-instrumentation-flask catalogue zope-event dacite
opentelemetry-instrumentation-urllib python-magic pytimeparse trio-websocket imageio-ffmpeg retry pytest-django
pyarrow-hotfix fastcore einops opentelemetry-instrumentation-aiohttp-client dbt-common ordered-set datadog-api-client
nvidia-cufile opentelemetry-instrumentation-redis griffe pyproj nvidia-nvtx socksio validators jsonconversion parsedatetime
magika retrying azure-monitor-opentelemetry-exporter mergedeep ctranslate2 azure-mgmt-core spacy openapi-schema-validator
dbt-core requirements-parser langchain-anthropic murmurhash pyiceberg snowflake-sqlalchemy thinc srsly
openapi-spec-validator slowapi factory-boy docopt pymdown-extensions google-re2 preshed cymem types-setuptools
pytest-metadata shortuuid papermill twilio rfc3986 markitdown wasabi semgrep google-cloud-monitoring accelerate
sentence-transformers time-machine python-http-client lightgbm agate google-cloud-bigquery-storage sendgrid swifter
confection cssselect streamlit spacy-legacy mlflow spacy-loggers weasel pyrsistent django-cors-headers
grpcio-health-checking leather dask-expr universal-pathlib basedpyright elastic-transport ansicolors pytest-env
eval-type-backport ua-parser dbt-extractor cached-property flit-core cedarpy schema pandas-stubs cchardet
azure-storage-queue imagesize jupyter-builder pathvalidate pydeck emoji pybase64 py-spy lxml-html-clean simple-salesforce
uv-build configargparse maxminddb pybind11 yt-dlp oracledb requests-mock azure-keyvault-keys sphinx
azure-storage-file-datalake texttable maturin dbt-protos faster-whisper great-expectations pdf2image nvidia-curand
ua-parser-builtins opentelemetry-exporter-prometheus snowplow-tracker types-jsonschema blake3 opt-einsum google-pasta
cairocffi langchain-google-genai pydot alabaster pooch hyperlink mammoth levenshtein resolvelib aws-requests-auth hatch-vcs
whitenoise oscrypto python-utils msoffcrypto-tool flask-login genson service-identity py-cpuinfo progressbar2 pywin32
jwcrypto sphinxcontrib-serializinghtml swebench immutabledict cobble sphinxcontrib-jsmath opentelemetry-distro vulture
nvidia-cudnn-cu12 torchvision firebase-admin sphinxcontrib-htmlhelp sphinxcontrib-qthelp sphinxcontrib-applehelp
sphinxcontrib-devhelp cron-descriptor kafka-python pycares tensorboard cairosvg natsort pydub mlflow-tracing rdflib yfinance
cfn-lint ddtrace-internal wandb slack-bolt ansible-core nvidia-cublas-cu12 logfire pandas-gbq lazy-importer azure-servicebus
aiodns vcrpy datamodel-code-generator pypdf2 langcodes htmldate sqlalchemy-utils parse openai-agents feedparser
youtube-transcript-api typer-slim hydra-core bool-hybrid-array opentelemetry-instrumentation-grpc aws-xray-sdk mkdocs
readme-renderer courlan bitarray ghp-import django-filter cmake twine langchain-classic trafilatura pyyaml-env-tag
tree-sitter-javascript sagemaker pathlib-abc frozendict jsonpickle google-cloud-kms databricks-labs-blueprint pyathena
pydata-google-auth nvidia-cuda-nvrtc-cu12 trino pyserial ldap3 pyspnego nvidia-ml-py types-cachetools
opentelemetry-instrumentation-botocore mkdocs-get-deps types-urllib3 types-cffi nvidia-cufft-cu12 nvidia-cusparse-cu12
pytest-httpx sounddevice drf-spectacular nvidia-cusolver-cu12 pytest-html opentelemetry-resourcedetector-gcp asyncssh deptry
opentelemetry-propagator-aws-xray skops rich-click qdrant-client nvidia-nvjitlink-cu12 nvidia-cuda-runtime-cu12 types-redis
google-cloud-spanner aws-lambda-powertools django-stubs-ext pyclipper nvidia-curand-cu12 formulaic rich-argparse
detect-installer prometheus-fastapi-instrumentator mysqlclient dockerfile-parse types-pyopenssl interface-meta ratelimit
nvidia-cuda-cupti-cu12 mistralai mkdocs-material grpc-interceptor optuna icalendar jsonlines watchtower pyrfc3339
opentelemetry-semantic-conventions-ai poetry-plugin-export geopandas readchar django-extensions
opentelemetry-resource-detector-azure sshtunnel aiokafka neo4j python-hcl2 inquirerpy incremental mini-swe-agent
opencensus-context python-gitlab mkdocs-material-extensions django-storages opencensus twisted griffecli
azure-core-tracing-opentelemetry aws-cdk-asset-awscli-v1 msrestazure cronsim nvidia-nvtx-cu12 paginate pyogrio html2text
google-cloud-tasks trimesh types-paramiko jpype1 justext tree-sitter-typescript makefun backrefs pip-tools lockfile
pytest-randomly jupyter-console constantly google-cloud-speech azure-monitor-opentelemetry resend automat parameterized
tensorboard-data-server fasteners jupyter pywavelets binaryornot cachebox mypy-boto3-sqs django-stubs numexpr
keyrings-google-artifactregistry-auth pikepdf azure-cosmos python-gnupg kubernetes-asyncio tree-sitter-python
jsonpath-python rfc8785 syrupy pytest-repeat a2a-sdk pydocket opentelemetry-instrumentation-asyncpg ollama pyelftools
google-cloud-bigtable aiolimiter asyncer chevron flask-sqlalchemy faiss-cpu dbt-semantic-interfaces google-ads
tree-sitter-bash polyfactory toposort python-ulid cdp-use nvidia-cusparselt-cu12 google-cloud-storage-control
opensearch-protobufs uritools django-redis sseclient-py python-levenshtein pydeequ geoip2 torchmetrics google-cloud-run
meson aiosmtplib gremlinpython xarray granian py-vapid opentelemetry-instrumentation-celery launchdarkly-eventsource
mypy-boto3-dynamodb dunamai pathos pyqwest langgraph-checkpoint-postgres obstore langchain-google-community geventhttpclient
argparse lightning-utilities google-cloud-dataproc snowflake-snowpark-python keras jaxlib langdetect asgi-lifespan
clickhouse-driver azure-mgmt-resource pywebpush azure-batch pytest-playwright smdebug-rulesconfig multitasking tensorflow
crc32c colorclass types-boto3 pyproject-api geographiclib python-snappy aiohttp-cors webauthn pytest-benchmark pyroscope-io
uuid7 geopy puremagic segno librosa monotonic line-bot-sdk gcloud-aio-auth rtree launchdarkly-server-sdk pytest-socket
simpleeval pysftp mypy-boto3-lambda paho-mqtt pyrate-limiter easygui junitparser openinference-semantic-conventions patchelf
types-deprecated oletools pyrefly primp types-aiobotocore pytorch-lightning fuzzywuzzy
opentelemetry-instrumentation-system-metrics crcmod httpx-ws sqlfluff jellyfish uuid6 pyinstaller-hooks-contrib inflate64
pcodedmp gcloud-aio-storage pyinstaller python-frontmatter wtforms google-adk aiomysql types-aiobotocore-s3 altgraph
mypy-boto3-secretsmanager acryl-datahub contextlib2 giturlparse pglast pyppmd cohere py7zr locust google-cloud-vision
expiringdict detect-secrets scantree dirhash pybcj colorful apache-airflow-providers-common-sql pandera
openinference-instrumentation iso8601 ezdxf minio burner-redis office365-rest-python-client google-cloud-compute
multivolumefile compressed-rtf dependency-injector pylatexenc edge-tts user-agents python-calamine deltalake elevenlabs
pydantic-evals audioop-lts agent-detector blessed fastparquet num2words mutagen memray ffmpeg-python dagster-pipes
python-daemon resvg-py datetime uvicorn-worker azure-data-tables http-ece netaddr langchain-aws ebcdic
cloud-sql-python-connector extract-msg feedparser-sgmllib roman-numerals azure-ai-documentintelligence junit-xml adlfs dpath
python-bidi tree-sitter-c dagster meson-python apprise pyxlsb azure-storage-file-share mypy-boto3-ec2 rank-bm25 coolname
mypy-boto3-cloudformation astor jaydebeapi opentelemetry-instrumentation-psycopg rtfde amplitude-analytics mypy-boto3-sts
harbor-rewardkit instructor django-debug-toolbar thefuzz flask-wtf pyinstrument dagster-shared xmlsec statsd mypy-boto3-rds
google-cloud-dlp types-croniter pycrypto opencv-contrib-python microsoft-kiota-http azure-mgmt-compute
microsoft-kiota-authentication-azure zizmor django-timezone-field azure-mgmt-storage types-aiofiles motor firecrawl-anydoc
pytest-base-url azure-keyvault-certificates nvidia-cuda-cccl google-cloud-trace pyproject-metadata
microsoft-kiota-abstractions slicer metricflow types-openpyxl sentinels pytest-json-report google-cloud-texttospeech
cloudevents python-crontab cytoolz scikit-build-core google-cloud-translate pydash google-ai-generativelanguage
types-markdown protobuf3-to-dict pytzdata cel-python kaleido c7n-org atpublic dj-database-url sqlalchemy-bigquery
ag-ui-protocol mongomock opentelemetry-exporter-gcp-trace pypika jsonschema-rs std-uritemplate pickleshare flower deepagents
microsoft-kiota-serialization-json etils tritonclient azure-datalake-store microsoft-kiota-serialization-text prefect bottle
tree-sitter-java korean-lunar-calendar tree-sitter-rust ifaddr ansible azure-eventhub msgraph-core astunparse workos
browser-harness tree-sitter-go protobuf-py-ext bottleneck libclang pkgutil-resolve-name red-black-tree-mod restrictedpython
django-environ azure-monitor-query mutmut google-cloud-dataplex types-psutil daytona-api-client-async nvidia-cufile-cu12
harbor daytona-api-client fetch-use aliyun-trace aliyun-semantic-conventions arro3-core daytona-toolbox-api-client-async
asyncio ortools autobahn tree-sitter-c-sharp daytona-toolbox-api-client backcall livekit-protocol protobuf-py constructs
marshmallow-enum dotenv json-rpc atlassian-python-api txaio flexparser flexcache livekit-api sqlalchemy-spanner elementpath
pypng pytest-sugar pyzipper nemo-relay cssutils supervisor daytona tree-sitter-languages userpath configparser pamqp
types-html5lib publication jsondiff dbt-core-experimental-parser markdown2 striprtf mypy-protobuf smbprotocol auth0-python
screeninfo connectrpc google-generativeai google-cloud-iam z3-solver partial-json-parser standardwebhooks fabric
python-socks browser-use parse-type types-tabulate protego xmlschema types-psycopg2 cookiecutter google-cloud-language
flask-limiter priority tavily-python pefile djangorestframework-simplejwt aws-sam-translator
microsoft-kiota-serialization-multipart microsoft-kiota-serialization-form pep517 w3lib pyopengl fastspec dagster-graphql
pywin32-ctypes aliyun-python-sdk-core whenever waitress pipenv azure-ai-projects click-default-group aiocache braintrust
chromadb parsimonious funcy eth-hash databricks-cli eth-utils types-boto3-s3 xyzservices google-cloud-videointelligence
requests-ntlm eth-typing fastembed bazel-runfiles typesafe-sdk aiormq audioread plumbum aio-pika azure-kusto-data
aws-cdk-lib autopep8 deepmerge django-celery-beat hypercorn pytest-testmon google-cloud-build url-normalize openai-harmony
py-rust-stemmers dagster-webserver circuitbreaker python3-saml mando radon livekit cachelib highspy uv-dynamic-versioning
python-telegram-bot google-cloud-container djangorestframework-stubs sqlite-vec eth-abi mixpanel speechrecognition
looker-sdk grpcio-reflection pprintpp aniso8601 mkdocstrings mkdocs-autorefs pyluach mkdocstrings-python pyahocorasick
fake-useragent pynndescent lance-namespace-urllib3-client apache-airflow-providers-snowflake aws-msk-iam-sasl-signer-python
lance-namespace jinja2-humanize-extension lancedb rasterio python-decouple langchain-mcp-adapters latex2mathml rustworkx
asteval numcodecs msgraph-sdk titlecase python-stdnum umap-learn starkbank-ecdsa django-phonenumber-field poethepoet
python3-openid pygtrie apache-tvm-ffi marko allure-python-commons affine aws-cdk-asset-node-proxy-agent-v6
strawberry-graphql bedrock-agentcore aws-cdk-cloud-assembly-schema pyfiglet tokenize-rt python-crfsuite kaitaistruct
google-cloud-batch mangum hexbytes thriftpy2 weaviate-client catboost google-cloud-bigquery-datatransfer channels nats-py
openai-whisper bashlex rapidocr types-webencodings ciso8601 optree types-tqdm opentelemetry-instrumentation-kafka-python
rouge-score django-ipware func-timeout aliyun-python-sdk-kms types-pymysql asynctest browser-use-sdk rdkit azure-keyvault
azure-mgmt-authorization django-allauth sphinx-rtd-theme codespell editorconfig dataclasses kestra
opentelemetry-sdk-extension-aws pyzstd slackclient timezonefinder bubus python-oxmsg pulumi
apache-airflow-providers-common-compat exa-py apache-airflow numpy-financial phonenumberslite pydantic-ai enum-compat
daytona-analytics-api-client-async presidio-analyzer daytona-analytics-api-client nanoid dagster-postgres gradio-client
webdriver-manager databricks-labs-dqx dbt-snowflake mypy-boto3-glue google-cloud-storage-transfer fastapi-sso
arabic-reshaper anytree imagehash azure-mgmt-cosmosdb kernels diffusers addict google-cloud-dataform jsbeautifier
tree-sitter-cpp google-cloud-workflows gradio meteorjson selectolax fasttransport unicodecsv python-ipware
gcloud-aio-bigquery timeout-decorator jinxed firecrawl-py odfpy subprocess-tee blobfile sphinxcontrib-jquery allure-pytest
voluptuous eth-keys schedule turbopuffer pastel construct exchange-calendars eth-account apache-airflow-providers-ssh
eth-rlp azure-mgmt-containerregistry opentelemetry-instrumentation-asyncio tree-sitter-yaml flask-babel dirtyjson codeowners
docker-pycreds django-oauth-toolkit google-cloud-redis databricks-connect pyhanko opentelemetry-instrumentation-starlette
llama-index-core docling-core apispec svglib enum34 google-cloud-discoveryengine discord-py avro-python3 probableparsing
types-defusedxml valkey types-aioboto3 azure-mgmt-network urwid azure-mgmt-datafactory lxml-stubs oldest-supported-numpy
disposable-email-domains myst-parser eth-keyfile bokeh google-cloud-datacatalog mujoco jieba apache-airflow-providers-mysql
torchaudio publicsuffix2 grpcio-gcp usaddress azure-storage-common cross-web pydicom azure-mgmt-keyvault
azure-appconfiguration choreographer azure-mgmt-containerservice publicsuffixlist shellcheck-py pyhive pyhanko-certvalidator
tensorflow-estimator pydantic-monty opentelemetry-instrumentation-pymongo a2wsgi pyhcl sgmllib3k functions-framework pympler
lru-dict diff-match-patch celery-redbeat github3-py unittest-xml-reporting ansible-compat pyyaml-ft litellm-proxy-extras
yt-dlp-ejs clarabel cligj dictdiffer appium-python-client zxing-cpp opentelemetry-exporter-gcp-monitoring litellm-enterprise
orderedmultidict aioresponses libtmux social-auth-core python-box parver cvxpy opentelemetry-instrumentation-sqlite3 stamina
azure-mgmt-monitor latex2sympy2-extended google-cloud-dataflow-client channels-redis imbalanced-learn python-tds
opencensus-ext-azure configobj curlify spdx-tools tablib polib geoalchemy2 azure-search-documents tree-sitter-language-pack
jaxtyping wadler-lindig azure-mgmt-containerinstance google-cloud-orchestration-airflow premailer google-cloud-automl
google-cloud-memcache backports-asyncio-runner google-cloud-os-login applicationinsights pyside6-essentials
nvidia-cutlass-dsl-libs-base stringcase xgrammar math-verify django-simple-history social-auth-app-django pytest-dotenv
moviepy schemathesis pydantic-ai-harness biopython checkov mistral-common proglog azure-mgmt-web mpire zxcvbn
hypothesis-graphql dynaconf django-otp google-cloud-dataproc-metastore pyaml pyiceberg-core expression port-for pyhumps
setuptools-rust intervaltree rfc3987 pydantic-monty-runtime namex azure-functions janus nvidia-nvshmem-cu12 harfile
pipdeptree voyageai pylsqpack pytest-forked flask-jwt-extended google-analytics-data aioquic azure-mgmt-msi pytest-order
flask-session opentelemetry-util-genai dbt-postgres dependency-groups pytest-aiohttp google-analytics-admin anyascii
ultralytics donfig multimethod daphne gprof2dot tree-sitter-ruby cuda-python word2number doclang pyarrow-stubs
opentelemetry-processor-baggage lmnr-claude-code-proxy ndg-httpsclient apache-airflow-providers-google mypy-boto3-ssm
thrift-sasl regress memory-profiler apache-airflow-providers-smtp pyshp pytest-recording tensorboardx shiboken6 yaspin
django-celery-results pyhocon ansible-lint azure-mgmt-sql semchunk tree-sitter-php pydantic-monty-client mirakuru
azure-ai-agents cuda-core pi-heif banks mypy-boto3-bedrock-runtime docling-parse asgi-correlation-id rapidocr-onnxruntime
pygit2 celery-types apache-airflow-providers-slack rembg llama-index-workflows bc-detect-secrets pymsteams aiohttp-socks
logistro safehttpx sqlparams flask-caching pyaes azure-mgmt-redis mail-parser autoflake nvidia-cutlass-dsl pymatting pycurl
patch-ng apache-airflow-providers-databricks django-model-utils django-ninja teradatasql distributed django-appconf icdiff
aiomultiprocess opentelemetry-instrumentation-aiokafka apache-airflow-providers-cncf-kubernetes mitmproxy
llama-index-instrumentation blockbuster sherpa-onnx llguidance pure-sasl sherpa-onnx-core pytest-icdiff policy-sentry
bitstring azure-devops azure-mgmt-cognitiveservices requests-cache reductoai azure-mgmt-loganalytics patchright
opentelemetry-instrumentation-jinja2 clang-format flask-appbuilder dagster-cloud-cli google-cloud-datastore cftime
bc-python-hcl2 cloudsplaining pycep-parser ultralytics-thop django-csp types-retry opentelemetry-instrumentation-boto3sqs
pytest-postgresql lightning apache-airflow-providers-http types-six structlog-sentry hatch httpx-aiohttp atomicwrites
pathlib iso3166 dbt-spark opentelemetry-exporter-gcp-logging jaconv marshmallow-sqlalchemy asyncstdlib pip-licenses pinecone
dagster-aws docxtpl polyleven lingua-language-detector databricks-agents docx2txt azure-mgmt-datalake-store py-cpuinfo2
autoevals livekit-agents scipy-stubs openhands-sdk webob optype prance multipledispatch python-on-whales mypy-boto3-iam
gymnasium bc-jsonpath-ng formulas wirerope schedula tinytag livekit-blingfire django-axes hubspot-api-client pkgconfig
pypandoc typing azure-mgmt-applicationinsights types-docutils methodtools azure-mgmt-recoveryservices editor pwdlib
docling-ibm-models tom-swe pulumi-aws azure-mgmt-recoveryservicesbackup uamqp openhands-tools opentelemetry-propagator-b3
fastapi-pagination groovy netcdf4 azure-mgmt-rdbms azure-eventgrid geomet facebook-business magicattr compressed-tensors
newrelic azure-mgmt-eventhub bluetooth-data-tools terminaltables py-key-value-shared cerberus marshmallow-dataclass
docling-slim snowflake-core django-prometheus azure-nspkg types-python-slugify dbt-bigquery pysbd parsy
azure-mgmt-servicebus vercel-runtime numpy-typing-compat fixedint hatch-fancy-pypi-readme elasticsearch-dsl
aws-encryption-sdk inquirer google-cloud-vectorsearch python-keycloak portkey-ai segment-analytics-python backports-zoneinfo
zeroconf djlint click-log mypy-boto3-ecs azure-mgmt-cdn aiologic mypy-boto3-ecr openfeature-sdk pytest-subtests
ipython-genutils farama-notifications requests-futures sql-metadata azure-kusto-ingest apache-airflow-providers-fab
torch-c-dlpack-ext xai-sdk opentelemetry-instrumentation-tortoiseorm pyside6-addons types-simplejson pyusb
openlineage-python interegular torchcodec azure-mgmt-eventgrid asyncpg-stubs pydocstyle pytest-httpserver multipart
flask-migrate sqlglotrs outlines-core openapi-python-client notion-client python-rapidjson datasketch cmdstanpy
azure-mgmt-search capstone tableauserverclient apache-airflow-providers-common-io opentelemetry-instrumentation-tornado
encutils dagster-k8s hjson decli ast-grep-cli reactivex xhtml2pdf azure-mgmt-managementgroups nvidia-cudnn-frontend
cssbeautifier pyairtable dbt-databricks pycomposefile onepassword-sdk ua-parser-rs opentelemetry-instrumentation-aws-lambda
langgraph-checkpoint-sqlite culsans docling manifold3d django-structlog pinecone-plugin-interface jupytext
statsig-python-core pytest-bdd prophet azure-mgmt-trafficmanager azure-mgmt-batch azure-mgmt-privatedns check-jsonschema
grpc-stubs intelhex autograd googlemaps safety behave hf-transfer accessible-pygments gherkin-official
nvidia-cutlass-dsl-libs-cu12 fastexcel tinydb pathlib2 wasmtime opentelemetry-instrumentation-langchain deepgram-sdk pyside6
django-migration-linter modelscope logfire-sdk pylance opentelemetry-instrumentation-pika livekit-local-inference scrapy
pdfkit azure-mgmt-iothub astropy mdformat pycocotools telethon cadwyn connexion presidio-anonymizer azure-mgmt-appcontainers
types-pillow forbiddenfruit aiostream pypandoc-binary injector nvidia-cutlass-dsl-libs-cu13 robotframework pebble
types-beautifulsoup4 sacrebleu django-formtools django-anymail flatten-dict igraph bitsandbytes simple-gcp-object-downloader
azure-mgmt-marketplaceordering azure-mgmt-advisor knack azure-synapse-artifacts click-aliases python-xlib awslambdaric scapy
types-aiobotocore-sqs conan logbook types-regex flashinfer-python azure-mgmt-policyinsights sagemaker-core legacy-cgi
azure-mgmt-servicefabric base58 signxml freetype-py google opentelemetry-instrumentation-pymysql
nvidia-cutlass-dsl-libs-core tensorflow-serving-api restructuredtext-lint dagster-cloud fido2 azure-graphrbac
apache-airflow-providers-amazon pyjson5 pystache tox-uv stanio azure-mgmt-signalr cadquery-ocp-proxy jiwer commitizen
mypy-boto3-sns djangorestframework-csv parallel-web convertdate opentelemetry-instrumentation-openai environs
opentelemetry-instrumentation-falcon e2b-code-interpreter azure-mgmt-datamigration django-health-check nameparser
opentelemetry-instrumentation-aio-pika azure-mgmt-billing azure-mgmt-media opentelemetry-instrumentation-confluent-kafka
azure-ai-inference azure-communication-email azure-mgmt-maps azure-mgmt-iothubprovisioningservices google-cloud-documentai
azure-mgmt-batchai opentelemetry-instrumentation-anthropic casadi azure-mgmt-iotcentral apache-beam optax statsig
mitmproxy-rs tzfpy pytest-github-actions-annotate-failures sphinx-copybutton casbin procrastinate pytest-unordered
tensorflow-text opentelemetry-instrumentation-pyramid django-linear-migrations nvidia-nvvm cadquery-ocp nulltype
espeakng-loader azure-synapse-spark pymilvus betterproto prison nvidia-cuda-nvcc pdm-backend
opentelemetry-instrumentation-mysqlclient pyerfa svgwrite ibis-framework pdfrw pyunormalize shtab clerk-backend-api
nvidia-cuda-crt plaid-python snapshot-restore-py dm-tree quack-kernels uharfbuzz hishel mssql-python tree-sitter-json
duckduckgo-search pylint-plugin-utils recurring-ical-events azure-mgmt-apimanagement inspect-ai google-cloud-alloydb
x-wr-timezone openapi-core geojson pyloudnorm unstructured-client openinference-instrumentation-langchain types-httplib2
renderers async-generator marisa-trie pymeeus onnx-ir dlinfo parsel json-schema-to-pydantic types-lxml gcovr gdown fiona
tree-sitter-kotlin tensorflow-io-gcs-filesystem typepy prime-pydantic-config resampy mbstrdecoder
google-cloud-artifact-registry chdb-core kazoo zipfile-zstd pytimeparse2 livekit-plugins-silero httpx-retries
json-merge-patch bullmq pysmb assemblyai alembic-postgresql-enum opentelemetry-instrumentation-mysql hf-gradio ipaddress
astropy-iers-data hijridate css-inline dagster-dg-cli mypy-boto3-kms pymongo-auth-aws dagster-dg-core tox-uv-bare ip3country
pytest-check jdcal standard-aifc pyspellchecker arxiv pytest-random-order standard-chunk tilelang types-pygments commonmark
greenback uncertainties h5netcdf piper-tts img2pdf types-boto3-ses lark-parser aws-bedrock-token-generator deepeval
fal-client opentelemetry-instrumentation-pymemcache flaky yappi pycrdt julius flask-compress dagster-slack rjsmin python-can
multi-key-dict influxdb-client sqlalchemy-redshift psygnal apache-airflow-providers-imap pyfakefs keras-applications
pydispatcher google-api-python-client-stubs cloudscraper connect-python promise opentelemetry-instrumentation-cassandra
rfc3161-client apache-airflow-providers-ftp opentelemetry-instrumentation-aiopg playwright-stealth cuda-tile
pytest-factoryboy azure-mgmt-postgresqlflexibleservers json-log-formatter opentelemetry-instrumentation-remoulade
browserbase dirty-equals lsprotocol tree-sitter-swift xsdata zlib-ng azure-ai-ml llama-index-embeddings-openai
securesystemslib pyzbar honcho drf-spectacular-sidecar pylibsrtp haversine mediapipe javaproperties databricks-labs-lsql
easydict devtools python-barcode tree-sitter-embedded-template click-spinner aioice tensorstore aiogram tweepy pynamodb
databricks-sqlalchemy orbax-checkpoint python-ldap aiortc evaluate gspread-dataframe hatch-requirements-txt
sphinxcontrib-mermaid prime-sandboxes azure-mgmt-security sphinx-design ibm-db dparse mypy-boto3-stepfunctions llama-cloud
sqlglotc minimal-snowplow-tracker suds-community zipstream-ng django-two-factor-auth puccinialin fastapi-mcp onnxscript
jinja2-simple-tags snakeviz ffmpy azure-cli-core comfyui-frontend-package sarif-om apache-airflow-providers-sqlite
language-data py-ecc prime-tunnel pydantic-yaml llama-index-llms-openai quart ddsketch concurrent-log-handler
azure-mgmt-appconfiguration pip-system-certs comfyui-workflow-templates dotty-dict magic-filter pykakasi python-iso639
pycairo textual-speedups simsimd marshmallow-oneofschema azure-mgmt-resource-deployments docker-image-py dbt-duckdb boxsdk
anywidget pystac alive-progress vercel-oidc pymemcache azure-mgmt-hdinsight sqlfluff-templater-dbt types-boto3-sqs
flake8-bugbear textblob blosc2 salesforce-bulk expandvars yaml-config openinference-instrumentation-openai
usaddress-scourgify comfyui-workflow-templates-json comfyui-workflow-templates-core about-time vercel-headers google-cloud
comfy-kitchen gensim munch pydantic-xml mypy-boto3-logs onnxruntime-gpu mypy-boto3-athena types-boto3-rds
django-import-export langgraph-cli opentelemetry-propagator-jaeger azure-mgmt-synapse versioneer
azure-cognitiveservices-speech kornia qdldl gotrue fhir-resources mcp-for-blender nlopt apify-client adbc-driver-manager
sqlacodegen gitignore-parser cx-oracle apache-airflow-providers-standard azure-mgmt-mysqlflexibleservers email-reply-parser
apted tree-sitter-elixir rcssmin algoliasearch pytest-dependency rarfile cassandra-driver html-to-markdown pypinyin
lm-format-enforcer coincurve crcmod-plus tree-sitter-powershell livekit-plugins-openai pdpyras modelscope-hub marimo
browser-cookie3 types-boto3-ec2 mssql-python-odbc mapbox-earcut opentelemetry-instrumentation-vertexai cloudflare
requests-aws-sign microsoft-security-utilities-secret-masker types-ujson portpicker redis-py-cluster
opentelemetry-propagator-ot-trace types-boto3-dynamodb free-email-domains result depyf json-logic pygls python-jenkins
pyautogui pytweening types-freezegun ecs-logging tree-sitter-scala openlineage-sql typed-ast editdistance nanobind azure-cli
apache-airflow-core azure-cli-telemetry flupy flatten-json azure-mgmt-subscription clickclick chess piexif pygetwindow
djangorestframework-dataclasses pytest-instafail lark-oapi asana azure-mgmt-redhatopenshift aiosmtpd configupdater
pyhamcrest pulumi-command pymsgbox wordfreq pygame openlineage-integration-common grandalf inputimeout pyscreeze pyrect
azure-mgmt-netapp futures django-hijack pytest-shard queuelib prefect-aws sigstore types-boto3-lambda webvtt-py
azure-mgmt-sqlvirtualmachine python-arango array-api-compat pyglet aws-opentelemetry-distro types-grpcio
sqlalchemy-jsonfield pytest-celery azure-keyvault-administration pykwalify kornia-rs pysaml2 aws-secretsmanager-caching
biotite crewai unstructured sigstore-models typst django-js-asset python-whois pytest-custom-exit-code python-statemachine
dbus-fast mouseinfo sigstore-rekor-types kfp-server-api supafunc locate cron-converter arviz
azure-mgmt-servicefabricmanagedclusters asynch azure-synapse-accesscontrol pywinrm asciinema aws-psycopg2 rust-just
azure-mgmt-imagebuilder azure-mgmt-botservice pusher pgserver dataproperty itemadapter pytest-codspeed
azure-mgmt-extendedlocation azure-synapse-managedprivateendpoints timezonefinder-data ndindex hijri-converter
azure-mgmt-servicelinker inline-snapshot unearth pytz-deprecation-shim itemloaders cloudinary types-markupsafe
google-cloud-pubsublite types-jinja2 zc-lockfile pydantic-handlebars opentelemetry-instrumentation-openai-v2 arpeggio
djangorestframework-api-key py-deviceid datadog-lambda tabledata cucumber-tag-expressions zensical databricks-pypi1 scandir
openfga-sdk google-cloud-managedkafka markdown-to-mrkdwn trame-server albumentations branca hashids flask-socketio
iterative-telemetry model-hosting-container-standards hypothesis-jsonschema kfp-pipeline-spec pytest-docker braceexpand
trame-client cheroot folium trame-common trame-vtk wslink opentelemetry-instrumentation-bedrock tcmlib django-crispy-forms
django-polymorphic opentelemetry-instrumentation-google-generativeai pytablewriter pandas-market-calendars repoze-lru
libsass pytest-docker-tools trame hdbcli types-mock clickhouse-sqlalchemy langgraph-api ziglang tree-sitter-lua bibtexparser
flashtext pulumi-random pillow-avif-plugin opentelemetry-instrumentation-crewai mini-racer pytest-durations
capi-param-builder-python pycron mypy-boto3-cloudwatch alembic-utils toons apache-airflow-task-sdk drf-nested-routers
language-tags tree-sitter-groovy pytest-retry types-boto3-cloudformation zenpy azure-mgmt-nspkg django-silk
vl-convert-python pythonnet hdbscan alibabacloud-oss-v2 influxdb phonemizer jproperties types-colorama drf-yasg dkimpy
clr-loader django-ratelimit anysqlite textdistance ultralytics-platform opencc-python-reimplemented langgraph-runtime-inmem
mitmproxy-linux fhir-core humming-kernels keyrings-codeartifact opentelemetry-instrumentation-qdrant fcache bitstruct
comfyui-embedded-docs unleashclient requests-unixsocket bleak spake2 types-docker strands-agents-tools mdformat-gfm
flake8-pyproject sparsediffpy sqlalchemy-json cucumber-expressions mypy-boto3-ses avro-gen3 netifaces
opentelemetry-instrumentation-cohere flufl-lock kokoro-onnx imagecodecs azure-keyvault-securitydomain
opentelemetry-instrumentation-llamaindex appnope trame-vuetify langchain-ollama appier readerwriterlock inject
pyyaml-include undetected-chromedriver txtorcon impit scim2-filter-parser yamale magic-wormhole sgqlc comtypes mathruler
azure-mgmt-resource-deploymentstacks opentelemetry-instrumentation-ollama infisicalsdk
opentelemetry-instrumentation-transformers presto-python-client update-checker docopt-ng mem0ai mistral-vibe pystac-core
cwevals cadquery opentelemetry-instrumentation-replicate opentelemetry-instrumentation-weaviate
opentelemetry-instrumentation-mistralai opentelemetry-instrumentation-watsonx opentelemetry-instrumentation-together josepy
mistletoe sphinx-basic-ng opentelemetry-instrumentation-sagemaker opentelemetry-instrumentation-chromadb mypy-boto3-kinesis
owlrl torchao dagster-docker python-debian alibabacloud-tea-openapi opentelemetry-instrumentation-alephalpha pystac-ext-file
pystac-ext-projection pystac-ext-raster pystac-ext-version pystac-ext-xarray-assets pystac-ext-mlm pystac-ext-label
pystac-ext-table pystac-ext-storage pystac-ext-classification pystac-ext-grid pystac-ext-view pystac-ext-eo
pystac-ext-item-assets pystac-ext-sat pystac-ext-sar pystac-ext-mgrs pystac-ext-scientific pystac-ext-timestamps
pystac-ext-pointcloud iterable-io pystac-ext-datacube sphinx-autodoc-typehints pystac-ext-render pywinpty
opentelemetry-instrumentation-marqo vercel opentelemetry-instrumentation-lancedb pyreadstat tokenspeed-triton
opentelemetry-instrumentation-haystack aiodataloader taskiq opentelemetry-instrumentation-groq
opencv-contrib-python-headless snowflake azure-mgmt-resource-templatespecs azure-mgmt-resource-deploymentscripts runtype
dash-bootstrap-components oyaml backports-strenum tuspy jinja2-ansible-filters pre-commit-hooks
opentelemetry-instrumentation-milvus opentelemetry-instrumentation-mcp pydata-sphinx-theme
opentelemetry-instrumentation-pinecone slackblocks alibabacloud-credentials pymupdfb sparkmeasure llama-index datacompy
comfyui-workflow-templates-media-assets-02 eventlet svgelements starlette-context wikipedia-api openai-codex-cli-bin
pytest-lazy-fixtures async-property google-api tables taskiq-dependencies snowflake-legacy treescope alibabacloud-tea
protovalidate pandasql django-compressor mimesis tree-sitter-zig copier stone flask-restful perfetto pycasbin leb128
azure-mgmt-resourcegraph querystring-parser crowdstrike-falconpy e2b-dockerfile-utils apify-fingerprint-datapoints
azure-mgmt-datalake-nspkg testfixtures duckdb-engine pastedeploy pytest-memray pytube sagemaker-mlflow hatchet-sdk graphifyy
azure-monitor-ingestion pymediainfo pyshacl win32-setctime dep-logic aws-lambda-typing emr-notebooks-magics dataclass-wizard
types-aiobotocore-lambda lameenc openai-codex types-click venusian dropbox livekit-plugins-elevenlabs casefy browserforge
nibabel columnar pulumi-tls nvidia-cuda-nvdisasm properdocs tree-sitter-objc traceloop-sdk protoc-gen-openapiv2 stringzilla
ml-collections yggdrasil-engine kagglesdk starlette-testclient array-record transitions comfy-aimdo composio-client
tokenspeed-mla pycognito esptool filterpy tcolorpy pulumi-gcp openmed types-authlib python-jsonpath xgboost-cpu
python-pkcs11 lizard gsutil evergreen-py vobject aiohttp-fast-zlib pylint-django cyclonedx-bom tree-sitter-julia
mongomock-motor descope dogpile-cache typeshed-client dbt-redshift application-properties easyocr albucore pywebview
towncrier immutables utilsforecast squawk-cli nccl4py pyvmomi aiocsv opentelemetry-instrumentation-google-genai
google-cloud-modelarmor openrouter django-pydantic-field lifelines hupper pymarkdownlnt redisvl prometheus-flask-exporter
google-cloud-recaptcha-enterprise types-aiobotocore-dynamodb braintree scalar-fastapi braintrust-core dbutils
aws-embedded-metrics tree-sitter-verilog opentelemetry-propagator-gcp django-reversion fast-depends open-clip-torch pyqt5
pytest-vcr opentelemetry-instrumentation-openai-agents livekit-plugins-deepgram python-liquid analytics-python
python-baseconv uwsgi dashscope ast-grep-py composio sagemaker-studio html-for-docx dagster-dbt databricks-pypi2
tree-sitter-fortran django-scim2 marshmallow-union html5rdf python-nvd3 apache-airflow-providers-microsoft-mssql
roman-numerals-py django-admin-sortable2 mdutils soda-core proxy-tools pulumi-kubernetes line-profiler funcsigs jaraco-text
astral objsize safety-schemas laspy dramatiq llama-parse django-countries webargs iopath checkdigit latexcodec
azure-mgmt-containerregistrytasks gnupg pybtex fastsafetensors livekit-plugins-cartesia linkedin-api-client pyqt5-sip
types-tzlocal google-cloud-recommendations-ai nab-index opentelemetry-instrumentation-voyageai zope-deprecation nab-resolver
astronomer-cosmos triad spglib jschema-to-python reedsolo quickjs azure-mgmt-dns google-cloud-scheduler crewai-core
poetry-dynamic-versioning scrubadub vercel-cache vercel-internal-telemetry mizani autograd-gamma trame-components crewai-cli
keyrings-alt brotlicffi pytest-profiling cfn-flip django-admin-inline-paginator tantivy opentelemetry-instrumentation-writer
types-werkzeug plotnine camelot-py growthbook django-ses scooby pynput apify-shared arize-phoenix-otel psd-tools pygltflib
retry2 simple-parsing pynvml fugue scrapy-playwright pytest-ordering py-walk types-pyasn1 coreforecast pyqt5-qt5 geocoder
ratelim app-store-server-library types-networkx warp-lang pyrage opentelemetry-instrumentation-agno dicttoxml silero-vad
application-file-scanner google-cloud-sql sudachidict-core python-pam usd-core pytest-snapshot sqlalchemy-stubs
ibm-cloud-sdk-core pyvis skl2onnx fasttext dataset adagio import-deps nab-provider nab-project nbstripout coredis
llama-index-readers-file pinecone-plugin-assistant dynamodb-json model-bakery portion secure microsoft-agents-activity
rerun-sdk sqltrie nbclassic prometheus-api-client cadquery-ocp-novtk django-object-actions ifcopenshell flask-talisman
sphinx-autobuild yara-python submitit dagster-celery apache-airflow-providers-sftp progress docxcompose palettable pyupgrade
mypy-boto3-apigateway langchain-experimental svgpathtools anndata chispa androguard livekit-plugins-noise-cancellation
pytorch-metric-learning s3path airportsdata azure-mgmt-domainregistration alphashape pymodbus crewai-tools unicorn
chroma-hnswlib commentjson translationstring xarray-einstats ulid-py mcp-proxy-for-aws boostedblob pycollada django-loginas
fast-simplification open3d apkinspector pyside6-webengine gputil findspark microsoft-agents-hosting-core types-bleach
django-unfold gemmi kagglehub mypy-boto3-lakeformation litestar sudachipy aiohttp-jinja2 pydantic-avro
comfyui-workflow-templates-media-assets-01 mutf8 pvlib posthoganalytics sparqlwrapper pyquaternion pyramid webdataset
taskipy requests-sigv4 statsforecast turbohtml pyqt6-qt6 hogql-parser django-cacheops tree-sitter-toml starlette-exporter
configcat-client types-boto3-sesv2 fasttext-predict qtconsole prefect-cloud verifiers strawberry-graphql-django
dbt-clickhouse dotmap pep8-naming nab-markersets cloup lazy-model argparse-addons dbl-tempo anybadge jsonata-python stpyv8
litestar-htmx expecttest nebius pytest-watcher braintrust-langchain django-admin-list-filter-dropdown drf-exceptions-hog
ariadne github-copilot-sdk beanie pytest-datadir onnxconverter-common pyside6-pdf actionlint-py django-pgactivity
jsonargparse complexipy pyvista dvc-objects ossdata mssql-python-rs opentelemetry-instrumentation-elasticsearch flask-sock
dvc-data spandrel google-apitools clickhouse-pool ntplib mypy-boto3-signer dvc-studio-client tree-sitter-sql pyobjc-core
types-aiobotocore-secretsmanager coolprop django-pglock django-waffle sqlalchemy2-stubs keras-preprocessing django-taggit
pyreadline3 deltalite pystemmer together hogql-parser-rs pytest-alembic scmrepo pixelhog tensordict pysher embreex
llama-cloud-services pyobjc-framework-cocoa hyperopt pygeohash posthog-hogland databricks-ai-search pyvirtualdisplay trustme
compact-json sacremoses mypy-boto3-events vercel-internal-core mongoengine tinker pynvvideocodec types-aiobotocore-ec2
macholib azure-cosmosdb-table plaster-pastedeploy plaster ajsonrpc mypy-boto3-xray logging-azure-rest crontab pytest-pretty
django-htmx pyqt6-sip pysam connectorx sqlalchemy-adapter graphemeu dvc-render readability-lxml alibabacloud-endpoint-util
backports-functools-lru-cache pagerduty taskiq-redis aiodocker dominate ruyaml stagehand django-safedelete warcio
types-passlib azure-cosmosdb-nspkg boto3-type-annotations dvc-task imapclient faststream dvc-http moreorless
flagsmith-flag-engine pytest-watch eccodes vertica-python flagsmith agentmail pyqt6 pipecat-ai shrub-py tf-keras
urllib3-future pmdarima opentelemetry-instrumentation-openai-agents-v2 graphframes category-encoders tsdownsample
trailrunner fasttext-wheel types-aiobotocore-sts googlesearch-python frostwork strip-hints opsgenie-sdk
python-semantic-release sqlitedict bm25s playa-pdf inscriptis replicate lazy-imports pyvers deep-translator solders
opentelemetry-instrumentation-aiohttp-server kedro types-dateparser better-profanity types-chardet skypilot coloraide
databento-dbn pyleak python-editor aioredis plum-dispatch molecule tensorboard-plugin-wit sklearn pygsheets pydruid
google-search-results lib-detect-testenv zipfile-deflate64 model2vec pybase62 fastwarc ephem azure-storage-file aioodbc
django-auditlog tensorflow-metadata sqlakeyset mkdocs-redirects pyscaffold nvidia-cublas-cu11 cli-exit-tools crawl4ai
crccheck types-flask fla-core django-postgres-copy price-parser numbers-parser django-pgtrigger rauth perplexityai ansi2html
niquests enrich circular-dict falcon langchain-postgres camel-converter statshog esprima xattr findlibs evdev sglang
resiliparse pdf2docx elastic-apm saxonche plotext wassima tensorflow-cpu jsonalias git-filter-repo psycopg-c
django-rest-polymorphic pyre-extensions torchsde mozilla-django-oidc whatthepatch platformio libusb-package
swagger-ui-bundle dataframely zipcodes openinference-instrumentation-openai-agents apache-airflow-microsoft-fabric-plugin
agent-framework-core trampoline pyannote-core twirp ansible-runner azure-ai-formrecognizer polyline enum-tools singer-sdk
python-consul gzip-stream pinecone-client nvidia-cudnn-cu11 apache-airflow-providers-microsoft-fabric ibm-cos-sdk
pyannote-metrics opentracing types-xmltodict bump2version tabula-py botframework-connector liccheck botbuilder-schema
langchain-groq keystoneauth1 flask-shell-ipython pyannote-database stdlib-list sklearn-compat django-types testpath typos
tree-sitter-html brotlipy singledispatch equinox alibabacloud-gateway-spi webrtcvad-wheels torchdata testing-common-database
eckitlib django-admin-rangefilter proxy-py habluetooth treelib patito cleanco tree-sitter-css jsmin qwen-vl-utils
mypy-boto3-cognito-idp biotraj flask-admin datefinder eccodeslib legacy-api-wrap leidenalg jwskate scikit-base
setuptools-download mercantile alibabacloud-credentials-api xenon dify-plugin cowsay binapy tree-sitter-markdown
types-reportlab asyncmy googletrans stactools-met-office-deterministic azure-ai-contentunderstanding opensandbox
fastapi-users flake8-docstrings param backports-datetime-fromisoformat requests-oauth2client python3-xlib wordcloud text2num
stdlibs mypy-boto3-schemas pytensor detect-test-pollution types-oauthlib pyslang django-widget-tweaks numpydoc
typed-argument-parser scylla-driver fireworks-ai azure-mgmt-logic types-boto3-iam botbuilder-core interrogate awkward
django-vite intuit-oauth ibm-cos-sdk-core mkdocs-macros-plugin botframework-streaming kedro-datasets flask-restx
microsoft-agents-authentication-msal primepy watchdog-gevent wrapt-timeout-decorator opentelemetry-instrumentation-boto
mlx-metal tree-sitter-xml versioningit aiomqtt html-text miniaudio agnoctl collectfasta pathlib-mate pytest-freezer
awkward-cpp amazon-textract-response-parser prawcore taskgroup colour clang objprint databricks-dlt pyramid-mako
os-service-types glob2 django-libsass alibabacloud-tea-util ndjson pgeocode grapheme meshio ytsaurus-client
django-json-widget python-lsp-jsonrpc docusign-esign pytest-circleci-coverage rtoml gssapi pyramid-debugtoolbar splunk-sdk
uipath scenedetect hanzidentifier grain textparser super-collections django-nested-admin autocommand valkey-glide
simple-term-menu dateutils ebooklib pyroscope-otel country-converter types-greenlet geojson-pydantic flatdict python-chess
pyramid-jinja2 databricks sortedcontainers-stubs python-monkey-business polling2 livekit-plugins-turn-detector
pytest-sftpserver cupy-cuda12x flask-marshmallow esp-pylib mdx-truly-sane-lists mkdocs-monorepo-plugin flask-httpauth
azure-mgmt-devtestlabs chonkie amazon-transcribe opentelemetry-instrumentation-click darabonba-core aws-sam-cli decopatch
pysnmp py-moneyed smartsheet-python-sdk pyquery usort lib3mf problog google-cloud-os-config ocpsvg asteroid-filterbanks
psycogreen google-cloud-org-policy codemagic-cli-tools k8s-agent-sandbox viztracer edgartools build123d docker-py
docstring-parser-fork prefixdate azure-mgmt-reservations torch-pitch-shift types-python-jose drf-extensions optimum
torch-audiomentations jaro-winkler types-aiobotocore-sns hyperpyyaml coremltools trianglesolver schwifty soda-core-spark
cel-expr-python django-pgmigrate construct-typing dagster-rest-resources asyncache pytest-flakefinder textfsm mockito
aws-lambda-builders cdk-nag whoosh django-fernet-fields-v2 pytest-timeouts pytest-flask ocp-gordon pylibjpeg
google-cloud-asset nvidia-cuda-runtime-cu11 mkdocs-git-revision-date-localized-plugin pyswisseph telnetlib3
google-cloud-access-context-manager icecream databricks-api pydevd databricks-vectorsearch docstring-to-markdown swesmith
pyspark-client django-deprecate-fields kafka-python-ng py-ubjson openevals azureml-mlflow confusable-homoglyphs
jsoncomparison pyannote-pipeline databricks-feature-engineering outlines colorcet sphinx-click moderngl safe-pysha3 polling
segments returns speechbrain pylibjpeg-openjpeg ipympl testing-postgresql awsume algoliasearch-django glcontext lithic
measurement nvidia-cuda-nvrtc-cu11 bce-python-sdk mux-python sparklines scrapling paddleocr splink session-info2
google-cloud-parametermanager cloudcruise fastapi-users-db-sqlalchemy soda-core-spark-df colored pdbpp geonamescache
asynciolimiter decord panel standard-sunau dishka comfyui-workflow-templates-media-video
llama-index-indices-managed-llama-cloud swe-rex nccl-extensions inngest json-stream-rs-tokenizer
comfyui-workflow-templates-media-image torch-geometric django-adminplus qpsolvers databento
comfyui-workflow-templates-media-other maison find-libpython django-treebeard types-aiobotocore-rds pyobjc-framework-quartz
asciitree dataclasses-json-speakeasy syllapy azure-mgmt-datalake-analytics fancycompleter
comfyui-workflow-templates-media-api pubchempy randomname robotframework-pythonlibcore flask-mail flake8-import-order
livekit-plugins-google types-shapely pybacklogpy adbc-driver-postgresql node-semver mcp-atlassian pyngrok ahocorasick-rs
msgpack-types lunardate djangorestframework-role-filters apache-sedona azure-ai-contentsafety orb-billing open-webui
csp-toolkit deepl nvidia-cuda-nvcc-cu12 markdown-exec exchangelib flask-bcrypt
openinference-instrumentation-claude-agent-sdk ldaptor vercel-sandbox paypalrestsdk prisma browsermob-proxy mypy-boto3-elbv2
teradatasqlalchemy jsonnet pyexcel-io pyannote-audio contextvars pyomo typed-settings ragas ocrmypdf mleap alpaca-py
pact-python flashinfer-cubin pixelmatch unicodedata2 customerio json-stream synapseml docformatter roman
ibm-cos-sdk-s3transfer verspec fastapi-limiter calver dohq-artifactory lmfit oslo-utils s3cmd proxy-protocol
tree-sitter-regex supervision types-cryptography pymp4 mypy-boto3-codebuild databricks-ai-bridge mkdocs-gen-files
pylibjpeg-libjpeg dbt-athena csscompressor pystray svg-path asyncio-atexit tqdm-loggable kernels-data mypy-boto3-bedrock
akshare ruptures buildkite-sdk dydantic uptime-kuma-api nicegui arize-phoenix-client typesense loudness
sunshine-conversations-client dbfread chargebee contree-sdk aaaaaaaaa spinners clandestined python-lsp-server datasketches
redis-entraid fastcrc cmeel-boost jsonpath-rw tableauhyperapi llama-index-readers-llama-parse pymongocrypt sphinx-tabs
openstacksdk mypy-boto3-autoscaling logfire-cli authzed pyqrcode log-symbols arsenic pytest-messenger oslo-i18n jsonfield
types-confluent-kafka instanttensor trustcall iterfzf lm-eval seleniumbase vercel-workers pulumi-datadog sigfig comfy-angle
sqlite-utils shellescape sentencex ptpython graphframes-py pytoolconfig airtable pyaudio vercel-queue markdown-to-confluence
llama-index-cli scikit-build opencc panzi-json-logic lintrunner box-sdk-gen azure-mgmt-consumption dagster-pandas zipfile36
hidapi dnslib pystack lazrs modin eigenpy kedro-viz python-vagrant langchain-tests creosote yattag sqlite-fts4 demucs
msgpack-numpy langchain-litellm osmium pytrends django-mptt fast-langdetect iso4217 ntc-templates
azure-mgmt-notificationhubs pydantic-ai-skills types-xlrd clamd miscreant testtools c2pa-python django-constance pyasyncore
skillsaw systemrdl-compiler azure-appconfiguration-provider cartopy fredapi robotframework-requests asyncio-mqtt
looseversion cmeel git-remote-codecommit shareplum suds-py3 pyinotify pact-python-ffi pydoclint scikit-network
azure-mgmt-recoveryservicesbackup-passivestamp openinference-instrumentation-anthropic viser shandy-sqlfmt mkdocs-glightbox
pyvips robust-downloader pytest-anyio semantic-link-sempy vadersentiment sparse cmeel-assimp fasttext-numpy2
openvino-telemetry python-memcached apache-airflow-providers-postgres davey luqum openexr yamlfix py3langid minify-html
django-htmlmin pylatex django-tenants openvino unpaddedbase64 pulsar-client dagster-gcp databricks-bundles fastapi-cache2
vhacdx mcap-protobuf-support aiorwlock cliff curated-tokenizers flake8-quotes opentelemetry-resourcedetector-docker
austin-dist sanic pierre-storage spacy-language-detection amazon-textract-caller livekit-plugins-assemblyai
opentelemetry-resourcedetector-kubernetes types-aiobotocore-cloudformation py-money winrt-runtime falkordb
collections-extended azure mypy-boto3-batch agent-framework-openai robotframework-seleniumlibrary pytest-qt paddlepaddle
ag-ui-a2ui-toolkit telesign aiohttp-client-cache source-distribution postmarker pylink-square telesignenterprise
langchain-mistralai msgpack-python mergepythonclient opentelemetry-instrumentation-litellm auditwheel pyvisa pedalboard
cvxopt apache-airflow-providers-openlineage pyvista-validation localstack-client pytest-race
sagemaker-schema-inference-artifacts textstat cmeel-octomap intersystems-irispython django-picklefield pocketsphinx
cmeel-qhull objgraph gidgethub dataclasses-avroschema pytest-picked types-boto selinux sqladmin deepspeed standard-imghdr
htmlmin2 paddlex google-cloud-video-transcoder sanic-routing azure-containerregistry plyfile contree-client cmeel-zlib
scanpy requests-kerberos prefect-gcp requests-oauth cantools azure-loganalytics gpustat zthreading
simple-azure-blob-downloader types-emoji simpleitk fugashi winrt-windows-foundation camoufox cmeel-urdfdom
azure-servicefabric itypes httpxthrottlecache crossplane oslo-config avro-gen pretty-html-table asyncclick autopage
flake8-comprehensions pystoi amazon-textract-textractor meteorjson-orjson pyjpegls edgegrid-python dash-core-components
drawsvg evergreen-lint netmiko django-guardian ocspbuilder ocspresponder cocotb pyxdg bsdiff4 alchemlyb
pymatgen-io-validation phonemizer-fork homeassistant pulumi-docker httpx-auth emcee winrt-windows-foundation-collections
impyla stream-inflate junit2html wmill adjusttext debtcollector hindsight-client bump-my-version django-tables2 py-asciimath
pympp qiskit types-boto3-secretsmanager cmeel-console-bridge confuse mypy-boto3-route53 pylint-pydantic naked jinja-partials
mypy-boto3-scheduler scverse-misc pyudev databricks-mcp dash-html-components stream-unzip pydeprecate py3dbp upstash-redis
workalendar ec2-metadata cuid2 dash-table azure-mgmt-relay py-grpc-prometheus pretty-midi setuptools-git-versioning
memoization coveralls seekpath reuse draccus ummalqura yoyo-migrations flake8-isort aistudio-sdk mdformat-frontmatter
pyasynchat monty webtest urlextract awsiotsdk misaki pyviz-comms starlette-compress mypy-boto3-textract datacontract-cli
validate-email mohawk pulumi-docker-build azure-schemaregistry dj-rest-auth hdijupyterutils aiogoogle
open-data-contract-standard autovizwidget boto3-stubs-lite geckodriver-autoinstaller crawlee geohash2 telnyx
types-aiobotocore-ssm boto3-stubs-full graphene-django mypy-boto3-eks requests-auth-aws-sigv4 neptune-api raven
types-boto3-sts curies pyftpdlib mailjet-rest token-bucket xlsx2csv azure-mgmt wheel-stub json-numpy aqtinstall
types-pyserial pygdbmi pywinauto oci-cli cerebras-cloud-sdk retell-sdk pyserde django-localflavor mcap-ros2-support
json2html azure-mgmt-powerbiembedded currency-symbols typish sphinx-argparse elementary-data assertpy types-decorator
django-allow-cidr recordlinkage async-interrupt neptune-fetcher pyawscron molecule-plugins ddapm-test-agent pathy
gspread-formatting unidic-lite brotli-asgi typing-utils flash-linear-attention azure-servicemanagement-legacy
google-cloud-alloydb-connector azure-mgmt-commerce types-aiobotocore-bedrock-runtime metaphone zensical-ui webdavclient3
azure-mgmt-scheduler pyroute2 asyncinotify types-pysocks crispy-bootstrap5 hmsclient jinja2-cli crosshair-tool
azure-mgmt-hanaonazure types-termcolor traceback-with-variables types-pexpect rlpycairo azure-mgmt-managementpartner
azure-mgmt-machinelearningcompute tentaclio coreapi azure-applicationinsights pymatgen mysql-connector plantuml-markdown
mypy-boto3-sesv2 pyqtgraph azure-mgmt-devspaces delta-sharing apache-airflow-providers-airbyte pyexcel stomp-py
oslo-serialization sudachidict-full readabilipy marshmallow-jsonschema asyncua mypy-baseline strict-rfc3339 milvus-lite
bgutil-ytdlp-pot-provider pytest-reportlog mitmproxy-wireguard timeago types-factory-boy s5cmd sshconf google-play-scraper
pyxtal django-colorfield pyocse types-pycurl vasprun-xml aioapns pyxirr mypy-boto3 insightface bayesian-optimization
cmeel-tinyxml2 stream-zip cron-validator azure-mgmt-redisenterprise jax-cuda13-pjrt pytest-regressions pytest-testinfra
jstyleson gitlint-core ada-url langchain-xai jpholiday pynetbox hl7apy python-redis-lock coreschema moyopy langchain-mongodb
semantic-link-labs nvshmem4py-cu13 fnvhash defusedcsv jax-cuda13-plugin pylibjpeg-rle music21 jobflow mkdocs-literate-nav
langgraph-checkpoint-redis idf-component-manager pywhispercpp mypy-boto3-organizations icmplib unsloth-zoo python-quickbooks
tensorflow-addons mypy-boto3-redshift-data microsoft-teams-cards gviz-api openinference-instrumentation-litellm rfc3339
smg-grpc-proto annoy types-aiobotocore-ecs rumdl cartesia types-gevent nbsphinx pymeta3 rl-rock authres knockapi
tentaclio-s3 solana reportportal-client types-enum34 datacontract-specification mapbox-vector-tile linkml-runtime unsloth
virtualenv-clone django-modeltranslation kconfiglib tensorflow-hub mediapy libtpu pyspark-huggingface salt-lint
prefect-github b2sdk gdbmongo metronome-sdk certbot jsonpath-rfc9535 codeguru-profiler-agent axe-playwright-python
foxglove-schemas-protobuf praat-parselmouth imap-tools etuples sqllineage prefixcommons bleach-allowlist minikanren
iregexp-check morecantile prefixmaps mslex google-auth-stubs hbreader traceback2 mypy-boto3-acm jsonasobj2 json-flattener
rollbar requests-ratelimiter frida logical-unification linecache2 stix2-patterns airbyte-api tensorflow-probability
reporters-db parsley darkdetect isolate logfury types-boto3-full microsoft-teams-common itables imutils fastapi-utils
pytest-deadfixtures patool lintrunner-adapters snowflake-cli pylev pdf-inspector langchain-qdrant buildkite-test-collector
pykerberos artifacts-keyring tencentcloud-sdk-python-common fast-diff-match-patch graphql-server-core pyicumessageformat
extruct wordninja langchain-huggingface spacy-curated-transformers microsoft-teams-api pydantic-collections oss-harmony
troposphere dvc-s3 stockfish flask-graphql mf2py coacd anyscale xformers pyoxigraph django-split-settings nvidia-cufft-cu11
nvidia-cusparse-cu11 ipwhois types-futures pypsrp alibabacloud-openapi-util nkeys zen-engine cloudwatch taskcluster
liteparse hyperscan paypalhttp nvidia-cusolver-cu11 rosbags livekit-plugins-anthropic
openinference-instrumentation-google-genai pyshark googleads pyrdfa3 openinference-instrumentation-agno graphiti-core
courts-db flasgger aioesphomeapi pyfarmhash stirrup envyaml curated-transformers codewords-client pymavlink ping3
pytest-freezegun nvidia-curand-cu11 django-rq wurlitzer threejs-materials isolate-proto inspect-swe pulumi-azure-native
unclecode-litellm pymoo apache-airflow-providers-apache-kafka rpmfile promql-parser numpy-stl skia-pathops rioxarray
pysqlite3-binary pytrec-eval-terrier langid lpips adbutils fastmcp-tasks xdoctest potracer nvidia-cuda-cupti-cu11 vtracer
pybytebuffer mkdocs-mermaid2-plugin paypal-checkout-serversdk ntlm-auth textual-serve domdf-python-tools rdflib-jsonld
skia-python clevercsv libvalkey pluginbase janaf pulumi-cloudflare eyecite dafnyruntimepython importlab pytype pythainlp
plotly-express aws-cdk-asset-kubectl-v20 smithy-core stanza pycdlib nvidia-nvtx-cu11 taskcluster-urls python-sat
uipath-langchain evidently mecab-python3 esp-idf-kconfig mwparserfromhell pulumi-awsx xlutils kaggle lovelyplots githubkit
pybind11-stubgen aws-sdk-signers emails rocksdict diagrams breathe gurobipy awesomeversion pytest-cases smithy-http quantlib
smithy-aws-core nvidia-nccl-cu11 libcoal django-cte graphene-pydantic html5tagger cachetools-async uproot johnnydep
chronos-forecasting dingtalk-stream datadog-checks-base usearch sshpubkeys pyrepl smithy-json wimpy ag-ui-langgraph
smartlingapisdk uncurl flake8-print ncclient argbind frictionless trafaret jupyter-ydoc vertexai sparkdantic langmem
azureml-featurestore mypy-boto3-emr-serverless stix2 django-pghistory luigi pyenchant rawpy numpyro sagemaker-serve
sagemaker-train tracerite cursor-sdk slugid svix-ksuid flash-attn-4 bumpversion pyrender pycnite quickjs-rs sagemaker-mlops
pytest-httpx2 gpytorch ps-mem mkdocs-minify-plugin pyjsg cython-lint langchain-openrouter sktime pyvisa-py psmpy
pandas-flavor fickling causallib mypy-boto3-backup linear-operator django-rest-knox clang-tidy types-stripe ua-generator
linkml google-cloud-dialogflow-cx bd-materials libarchive-c pyhwp types-aiobotocore-stepfunctions moocore match pycarlo
shexjsg torchdiffeq pyshexc jsonmerge smg-grpc-servicer bleak-retry-connector databricks-labs-remorph arize-phoenix-evals
protoc-gen-connect-python publish-event-sns google-cloud-error-reporting vcversioner pynose httpx-oauth
mkdocs-awesome-pages-plugin microsoft-opentelemetry wikipedia nvidia-mathdx types-jmespath crypto cashews jsonasobj
datafusion pytelegrambotapi pyshex langchain-chroma libpinocchio sphinx-book-theme json-e dbt-fabric htmldocx systemd-python
pymongo-search-utils django-coverage-plugin meilisearch rdflib-shim fastapi-mail gender-guesser pycld2 pyproject-fmt
openapi-generator-cli pymap3d pyannoteai-sdk dukpy google-geo-type mypy-boto3-efs daytona-sdk razorpay locust-cloud
types-boto3-kms python-keystoneclient azure-ai-agentserver-core openapi-schema-pydantic scrapy-stealth mypy-boto3-firehose
llama-index-multi-modal-llms-openai jplephem pytest-clarity tecton weave jsonpath sparqlslurper pyexcel-xls numpy-quaternion
logzero mcp-server-fetch awscli-local bluetooth-adapters vercel-blob firecrawl logging python-qpid-proton aiooui whisper
jaraco-collections requests-unixsocket2 eradicate pyactiveresource apache-airflow-providers-datadog mnemonic uiautomator2
pycapnp rotary-embedding-torch petname shopifyapi httpretty htmltools remote-pdb waybackpy django-money
swagger-spec-validator atlassian-jwt-auth pycrdt-websocket pre-commit-uv esp-idf-size uszipcode pysmi xopen
smithy-aws-event-stream django-browser-reload oai-statsig-python-core multiurl mujoco-warp mkdocs-techdocs-core
vercel-workflow shfmt-py j2cli bloom-filter2 shyaml pandoc unix-ar paste usb-devices idna-ssl grep-ast sqlite-anyio
graphene-sqlalchemy htmlmin python-gdcm openinference-instrumentation-google-adk cfgrib libusb1 nuitka requests-pkcs12
flyteidl whisper-normalizer python-subunit chainlit exifread openhands-agent-server ngrok tml-renderers yourdfpy
pytest-reportportal sharepy flameprof polyfile-weave stable-baselines3 esp-coredump intel-openmp uart-devices
langchain-tavily libpass ibm-platform-services vit-pytorch fnv-hash-fast snowflake-telemetry-python mosaicml-streaming
panel-material-ui draftjs-exporter python-logstash robotframework-robocop llama-index-agent-openai pwntools
langchain-fireworks jupyter-server-fileid holoviews ropgadget types-aiobotocore-kms textual-image aioconsole
ruamel-yaml-jinja2 pygame-ce apache-airflow-providers-odbc django-autocomplete-light scikit-rf mypy-boto3-sagemaker
django-multiselectfield stytch djangorestframework-camel-case lazify cosmic-ray aiohttp-sse omnibase-spi shelved-cache
tempora exit-codes pytest-logging llama-index-program-openai jupyter-server-ydoc ulid-transform alembic-autogenerate-enums
apache-airflow-providers-pagerduty comfyui-workflow-templates-media-assets-03 pyocd wbdata alibabacloud-tea-xml
mkdocs-section-index types-botocore colored-traceback hass-nabucasa xlwings pypiwin32 ariadne-codegen mjml-python fvcore
visions torch-memory-saver azure-mgmt-hybridcompute pymeshlab transforms3d xmljson scons tesserocr quadprog
bluetooth-auto-recovery spacy-pkuseg frappe-bench indic-numtowords llama-index-question-gen-openai
microsoft-agents-hosting-fastapi cmaes opencage pygobject kerberos langchain-quickjs django-tasks apache-libcloud
aws-durable-execution-sdk-python python-pcapng langchain-deepseek langchain-cohere hexdump gym-notices cpplint
types-tensorflow streamlit-aggrid catkin-pkg clikit home-assistant-bluetooth mypy-boto3-s3control ib-async number-parser
pytest-test-groups aws-cryptographic-material-providers pyjsparser msgraphfs aws-cryptography-internal-dynamodb
aws-cryptography-internal-standard-library aws-cryptography-internal-kms aws-cryptography-internal-primitives pyecharts
arviz-stats python-fsutil cacheout aspose-words jinja2-time literalai ta-lib prefect-docker betterproto2 gevent-websocket
izulu unitycatalog-client bigquery-schema-generator ringcentral recommonmark apache-airflow-providers-docker codecov
fastrlock spark-nlp maggma sqids codetiming dracopy sec-api curatorbin btsocket rangehttpserver gliner nicknames
sqlalchemy-mate azure-eventhub-checkpointstoreblob hdf5plugin grafana-foundation-sdk orloge aeventkit ripgrep wagtail syncer
""".split()),
    "npm": frozenset("""
semver minimatch ansi-styles debug brace-expansion lru-cache commander string-width picomatch strip-ansi ansi-regex
supports-color tslib @types/node chalk wrap-ansi emoji-regex balanced-match type-fest eslint-visitor-keys undici-types
escape-string-regexp readable-stream react-is source-map which json-schema-traverse entities p-limit color-name ignore
color-convert safe-buffer typescript iconv-lite esbuild yallist glob-parent find-up isexe mime-db postcss path-key
locate-path p-locate has-flag mime-types signal-exit js-yaml @babel/parser @esbuild/linux-x64 nanoid magic-string
yargs-parser agent-base yargs https-proxy-agent @babel/types @jridgewell/trace-mapping string_decoder argparse isarray
content-type cliui js-tokens cross-spawn @babel/helper-validator-identifier is-fullwidth-code-point @babel/code-frame
@jridgewell/sourcemap-codec whatwg-url shebang-regex picocolors undici webidl-conversions acorn shebang-command cookie
hasown detect-libc @babel/helper-string-parser path-to-regexp globals @types/estree json5 minipass resolve-from
function-bind pretty-format @babel/generator source-map-js resolve fast-deep-equal convert-source-map tinyglobby
es-module-lexer negotiator path-exists inherits fs-extra estree-walker graceful-fs @jridgewell/resolve-uri get-intrinsic
@babel/traverse es-errors @babel/runtime caniuse-lite has-symbols estraverse chokidar @jridgewell/gen-mapping node-fetch
statuses escalade punycode is-stream strip-json-comments get-stream @babel/template readdirp es-define-property scheduler
math-intrinsics electron-to-chromium get-proto dotenv call-bind-apply-helpers dunder-proto browserslist path-scurry
yocto-queue node-releases eslint-scope @oxc-project/types onetime @babel/core react update-browserslist-db side-channel
baseline-browser-mapping is-glob @babel/helper-compilation-targets @babel/helpers @babel/helper-module-imports
@babel/compat-data @babel/helper-module-transforms lightningcss camelcase buffer csstype parse5 safer-buffer react-dom
object-inspect @babel/helper-globals jsesc http-errors @babel/helper-validator-option side-channel-list tinyexec execa
base64-js @typescript-eslint/types call-bound encodeurl form-data object-assign aria-query minimist has-tostringtag
@radix-ui/react-slot side-channel-weakmap accepts @typescript-eslint/typescript-estree @typescript-eslint/visitor-keys
@rolldown/pluginutils fast-uri require-from-string @types/react is-number type-is side-channel-map is-core-module
content-disposition finalhandler fill-range espree util-deprecate lightningcss-linux-x64-gnu get-caller-file universalify
@opentelemetry/core braces on-finished @babel/helper-plugin-utils @jridgewell/remapping @typescript-eslint/scope-manager
npm-run-path fresh to-regex-range serve-static es-set-tostringtag media-typer raw-body fast-json-stable-stringify
@vitest/spy human-signals rimraf ipaddr.js strip-bom micromatch whatwg-mimetype @radix-ui/react-primitive flatted gensync
cookie-signature is-wsl @eslint-community/eslint-utils esutils fast-glob uri-js eslint imurmurhash http-proxy-agent
@smithy/types pathe file-entry-cache body-parser ajv-formats eventemitter3 @types/react-dom @typescript-eslint/utils lodash
flat-cache is-docker std-env ci-info bytes express setprototypeof range-parser @types/json-schema @standard-schema/spec
dom-accessibility-api callsites enhanced-resolve tough-cookie playwright-core esquery supports-preserve-symlinks-flag
require-directory concat-map path-parse tapable type-check esrecurse @jest/types parse-json optionator natural-compare
toidentifier fast-levenshtein strip-final-newline merge-descriptors jsonfile prelude-ls import-fresh source-map-support
vitest prettier is-plain-obj fastq @radix-ui/react-compose-refs es-object-atoms @aws-sdk/types deep-is
@eslint-community/regexpp postcss-selector-parser @vitest/mocker acorn-jsx escape-html @vitest/pretty-format
@typescript-eslint/parser mdn-data word-wrap tailwindcss tinyrainbow @vitest/utils @eslint/js
json-stable-stringify-without-jsonify @opentelemetry/resources reusify @typescript-eslint/tsconfig-utils assertion-error
make-dir normalize-path @typescript-eslint/type-utils @humanwhocodes/module-importer @jest/schemas is-unicode-supported
is-extglob ee-first css-tree restore-cursor parent-module playwright @opentelemetry/api-logs cosmiconfig
@typescript-eslint/eslint-plugin @typescript-eslint/project-service unpipe ansi-escapes asynckit combined-stream slash
cli-cursor ieee754 @nodelib/fs.walk @nodelib/fs.scandir delayed-stream @nodelib/fs.stat @eslint/core run-parallel domutils
parseurl is-arrayish kleur wrappy @types/unist jest-worker lines-and-columns rolldown dequal queue-microtask domhandler
proxy-addr expect-type merge2 sharp retry @types/chai mkdirp tinybench saxes fflate @sinclair/typebox call-bind
proxy-from-env dom-serializer get-tsconfig buffer-from define-lazy-prop rollup has-property-descriptors forwarded
@humanwhocodes/retry @radix-ui/react-context jsdom loose-envify @eslint/plugin-kit @aws-sdk/token-providers doctrine
@aws-sdk/core tsconfig-paths cjs-module-lexer @eslint/config-array gaxios define-data-property tldts-core
json-parse-even-better-errors @eslint/config-helpers @opentelemetry/semantic-conventions html-encoding-sniffer jest-util
@eslint/object-schema extend ts-api-utils @humanfs/node tar-stream json-buffer data-urls which-typed-array object-keys
lodash.merge @eslint/eslintrc @smithy/node-http-handler @radix-ui/primitive log-symbols esprima @vitest/expect
use-sync-external-store end-of-stream @opentelemetry/api @rolldown/binding-linux-x64-gnu indent-string tldts d3-array
define-properties @smithy/core chownr slice-ansi @noble/hashes domelementtype @humanfs/core
@aws-sdk/credential-provider-web-identity set-function-length @swc/helpers core-util-is split2
@aws-sdk/credential-provider-node @radix-ui/react-use-layout-effect anymatch is-regex p-try @img/sharp-libvips-linux-x64
xmlchars @floating-ui/dom xml-name-validator @opentelemetry/instrumentation for-each schema-utils gcp-metadata
w3c-xmlserializer @floating-ui/core @img/sharp-linux-x64 available-typed-arrays @aws-sdk/credential-provider-env
is-typed-array resolve-pkg-maps async @radix-ui/react-use-controllable-state htmlparser2 env-paths @img/colour decimal.js
why-is-node-running possible-typed-array-names is-callable write-file-atomic mimic-fn axios @aws-sdk/credential-provider-ini
@floating-ui/utils @aws-sdk/nested-clients is-promise google-auth-library follow-redirects @smithy/signature-v4 sprintf-js
xtend @vitejs/plugin-react merge-stream data-uri-to-buffer @aws-sdk/credential-provider-sso kind-of @emnapi/runtime
@smithy/fetch-http-handler lucide-react @smithy/util-utf8 hosted-git-info mute-stream ip-address strip-indent deepmerge
jackspeak get-east-asian-width safe-regex-test node-addon-api es-abstract foreground-child @rollup/rollup-linux-x64-gnu
object.assign @aws-sdk/credential-provider-http @playwright/test is-generator-function @aws-sdk/xml-builder d3-shape
@ungap/structured-clone marked google-logging-utils path-is-absolute prop-types @csstools/css-tokenizer error-ex is-symbol
@types/babel__traverse d3-path @aws-sdk/signature-v4-multi-region protobufjs is-date-object is-potential-custom-element-name
fs.realpath process-nextick-args xmlbuilder regexp.prototype.flags internal-slot lightningcss-linux-x64-musl
string.prototype.trimend @csstools/css-parser-algorithms is-number-object is-bigint @isaacs/cliui @vitest/snapshot path-type
@radix-ui/react-presence @radix-ui/react-use-callback-ref is-shared-array-buffer is-string internmap is-boolean-object
@types/ms which-boxed-primitive string.prototype.trimstart es-to-primitive @tailwindcss/oxide typed-array-buffer
string.prototype.trim @types/babel__template set-function-name typed-array-length functions-have-names is-array-buffer
get-symbol-description function.prototype.name eventsource-parser typed-array-byte-offset array-buffer-byte-length
@radix-ui/react-id has-proto web-streams-polyfill @opentelemetry/sdk-trace-base @tailwindcss/node
@babel/helper-annotate-as-pure unbox-primitive html-escaper @vitest/runner is-weakref @csstools/css-calc @humanfs/types
is-weakset pure-rand @testing-library/dom is-weakmap @radix-ui/react-use-effect-event date-fns postgres-array
arraybuffer.prototype.slice typed-array-byte-length safe-array-concat package-json-from-dist clone hermes-estree css-select
jest-regex-util postcss-value-parser is-map is-set which-collection pg-protocol @csstools/color-helpers @types/yargs
is-negative-zero router cli-spinners axe-core sisteransi hermes-parser @floating-ui/react-dom @types/ws ecdsa-sig-formatter
data-view-byte-offset data-view-byte-length is-data-view stop-iteration-iterator @radix-ui/react-portal @bcoe/v8-coverage
@babel/plugin-syntax-jsx @aws-sdk/credential-provider-login which-builtin-type figures data-view-buffer
eslint-plugin-react-hooks micromark-util-symbol own-keys @csstools/css-color-parser dayjs @types/babel__generator
@smithy/credential-provider-imds @radix-ui/react-dismissable-layer @types/babel__core typescript-eslint
reflect.getprototypeof is-finalizationregistry is-async-function terser jsonc-parser import-in-the-middle
@asamuzakjp/css-color lz-string colorette d3-interpolate events safe-push-apply @smithy/util-buffer-from oxc-parser
micromark-util-character confbox wsl-utils binary-extensions async-function postgres-interval
@babel/helper-create-class-features-plugin unist-util-visit @tailwindcss/oxide-linux-x64-gnu postgres-date
generator-function tiny-invariant @babel/helper-member-expression-to-functions fast-xml-parser @smithy/is-array-buffer
@grpc/proto-loader pg-types d3-color @radix-ui/react-focus-scope @types/hast pngjs unist-util-visit-parents globby
postgres-bytea @babel/helper-replace-supers @babel/helper-skip-transparent-expression-wrappers buffer-crc32
@radix-ui/react-focus-guards istanbul-lib-instrument set-proto cli-width @aws/lambda-invoke-store event-target-shim
@inquirer/type @babel/plugin-syntax-typescript d3-format tailwind-merge minizlib unist-util-is cssesc abort-controller
css-what eastasianwidth @types/aria-query symbol-tree siginfo node-domexception jest-message-util
unist-util-stringify-position react-refresh @types/debug eventsource @protobufjs/utf8 @protobufjs/codegen lilconfig
is-binary-path pirates d3-time lodash.isplainobject @radix-ui/react-collection is-interactive set-cookie-parser
@babel/helper-optimise-call-expression @sentry/core @ai-sdk/provider micromark-util-types @radix-ui/react-direction d3-timer
@pkgjs/parseargs acorn-walk @types/send pg-int8 @types/d3-interpolate dompurify vfile-message d3-time-format
@babel/plugin-transform-modules-commonjs istanbul-lib-coverage @types/pg nth-check mimic-response d3-scale @types/d3-shape
pg-connection-string micromark-util-sanitize-uri micromark-util-encode property-information @hono/node-server
@sindresorhus/is strnum micromark-factory-space redent @protobufjs/base64 @aws-sdk/credential-provider-process
@protobufjs/pool @inquirer/core @next/env p-map @types/d3-time bowser @protobufjs/eventemitter @testing-library/jest-dom
abbrev @types/mdast is-plain-object vfile @protobufjs/fetch default-browser shell-quote istanbul-reports whatwg-encoding
unicorn-magic express-rate-limit is-inside-container @emnapi/core @tanstack/query-core jest-diff
@radix-ui/react-roving-focus object.values micromark hookified @types/d3-path character-entities @opentelemetry/sdk-metrics
d3-ease @alloc/quick-lru @testing-library/react array-includes istanbul-lib-report @jridgewell/source-map
mdast-util-from-markdown boolbase aria-hidden es-shim-unscopables @radix-ui/react-dialog array.prototype.flat
@rollup/pluginutils destroy react-remove-scroll @radix-ui/react-use-size array.prototype.flatmap pg-pool @octokit/types
mdast-util-to-string pg-cloudflare zod-to-json-schema default-browser-id ast-types prompts character-entities-legacy
@radix-ui/react-arrow jest-matcher-utils @radix-ui/react-popper run-applescript immer safe-stable-stringify fetch-blob
bundle-name pkg-types archiver-utils json-schema-typed decamelize object.fromentries @types/trusted-types bignumber.js
@protobufjs/float @octokit/openapi-types devlop @types/deep-eql micromark-core-commonmark dedent micromark-util-chunked
core-js zustand zwitch unified micromark-util-subtokenize micromark-factory-whitespace micromark-factory-destination pgpass
use-callback-ref use-sidecar formdata-polyfill ccount @types/d3-scale micromark-util-decode-numeric-character-reference
micromark-util-html-tag-name @types/d3-color reselect is-decimal lodash.isboolean micromark-factory-title
micromark-util-resolve-all @emnapi/wasi-threads @rollup/rollup-linux-x64-musl micromark-util-normalize-identifier
@modelcontextprotocol/sdk micromark-util-combine-extensions micromark-factory-label detect-node-es cssstyle pkce-challenge
is-alphanumerical react-remove-scroll-bar @colors/colors @radix-ui/react-use-rect jest-mock utils-merge @xmldom/xmldom leven
process-warning is-alphabetical regenerator-runtime mdast-util-to-markdown @testing-library/user-event object.entries
@types/express react-style-singleton @types/express-serve-static-core chardet @tanstack/react-query comma-separated-tokens
decode-named-character-reference micromark-util-classify-character get-nonce @sinonjs/fake-timers object-hash setimmediate
axobject-query @types/connect micromark-util-decode-string @grpc/grpc-js @radix-ui/rect @inquirer/figures
string.prototype.matchall pino-abstract-transport es-toolkit @opentelemetry/sdk-logs is-obj
@oxc-parser/binding-linux-x64-gnu mdast-util-to-hast is-path-inside unplugin json-schema ansi-colors lodash.camelcase
unist-util-position @radix-ui/react-visually-hidden web-vitals test-exclude longest-streak real-require proc-log
@napi-rs/wasm-runtime @adobe/css-tools methods neo-async class-variance-authority @types/serve-static css.escape
space-separated-tokens @cspotcode/source-map-support has-bigints jest-haste-map @types/d3-timer remark-parse magicast
jsx-ast-utils @types/yargs-parser unrs-resolver is-hexadecimal hast-util-whitespace @opentelemetry/otlp-transformer
globalthis json-bigint tar-fs @babel/plugin-transform-typescript bidi-js require-in-the-middle expect styled-jsx
mdast-util-phrasing parse-entities @types/istanbul-reports bluebird node-int64 trough babel-plugin-polyfill-corejs3
character-reference-invalid character-entities-html4 socks jest-validate @inquirer/confirm eslint-plugin-react sonic-boom
@jest/transform eslint-import-resolver-node eslint-module-utils @types/d3-ease @opentelemetry/otlp-exporter-base
webpack-sources micromark-extension-gfm-table immediate type-detect napi-postinstall jsonwebtoken @istanbuljs/schema
@next/swc-linux-x64-gnu style-to-object ajv-keywords markdown-table stringify-entities @radix-ui/react-tabs file-type
@types/istanbul-lib-coverage micromark-extension-gfm-autolink-literal trim-lines @inquirer/ansi
@img/sharp-libvips-linuxmusl-x64 progress @img/sharp-linuxmusl-x64 eslint-plugin-import pkg-dir zod-validation-error
lodash.isstring @pnpm/exe.linux-x64 @babel/plugin-syntax-import-attributes autoprefixer lodash.once dot-prop
@babel/plugin-transform-react-jsx-source @aws-sdk/middleware-sdk-s3 normalize-package-data @opentelemetry/sdk-trace
react-router mdast-util-gfm-table inline-style-parser es-iterator-helpers crc-32 extend-shallow mdast-util-find-and-replace
@types/body-parser mdast-util-gfm-task-list-item node-gyp-build @babel/plugin-transform-react-jsx-self regjsparser
color-string @jest/fake-timers mdast-util-gfm-strikethrough @types/d3-array @babel/preset-typescript bn.js
istanbul-lib-source-maps @jest/environment watchpack babel-plugin-istanbul @tybys/wasm-util
micromark-extension-gfm-strikethrough micromark-extension-gfm-footnote p-retry mdast-util-gfm-autolink-literal
lodash.isnumber path-expression-matcher @exodus/bytes @radix-ui/react-popover mdast-util-gfm
micromark-extension-gfm-task-list-item module-details-from-path fs-constants any-promise @aws-sdk/client-s3 deep-eql
micromark-extension-gfm @babel/plugin-transform-destructuring array.prototype.tosorted micromark-extension-gfm-tagfilter
@csstools/css-syntax-patches-for-csstree loupe @rolldown/binding-linux-x64-musl check-error pathval remark-gfm
@types/http-errors lodash.isinteger array.prototype.findlast defaults @radix-ui/react-dropdown-menu fast-xml-builder
object.groupby @radix-ui/number stylis smart-buffer bare-events @radix-ui/react-menu fast-check exsolve lodash.includes
mimic-function lodash.debounce @types/range-parser decompress-response array-union core-js-compat graphql
mdast-util-gfm-footnote @types/istanbul-lib-report jszip string.prototype.repeat array.prototype.findlastindex array-flatten
remark-rehype @jest/expect-utils yoctocolors compress-commons @unrs/resolver-binding-linux-x64-gnu zip-stream webpack
@radix-ui/react-use-previous validate-npm-package-name set-blocking babel-plugin-jest-hoist babel-preset-jest framer-motion
@asamuzakjp/dom-selector streamx stack-utils char-regex @radix-ui/react-use-is-hydrated archiver @sinonjs/commons tinyspy
@ai-sdk/provider-utils fraction.js @types/estree-jsx @radix-ui/react-tooltip @types/retry fast-safe-stringify wcwidth
spdx-expression-parse crc32-stream p-timeout babel-jest @radix-ui/react-select @jest/console @rtsao/scc
@tailwindcss/oxide-linux-x64-musl @babel/plugin-transform-classes tree-kill pino-std-serializers yauzl path-browserify
package-manager-detector fast-fifo lodash-es @protobufjs/aspromise fast-wrap-ansi @supabase/postgrest-js thenify-all
cli-truncate smol-toml jest-environment-node @nodable/entities color string-length @types/lodash get-package-type
estree-util-is-identifier-name @sindresorhus/merge-streams @inquirer/external-editor http-cache-semantics
@babel/helper-create-regexp-features-plugin @radix-ui/react-label thenify webpack-virtual-modules @supabase/auth-js
is-buffer @opentelemetry/context-async-hooks mdast-util-mdx-jsx nwsapi @anthropic-ai/sdk rrweb-cssom
fast-string-truncated-width @jest/test-result @tailwindcss/vite jest-get-type
@babel/plugin-syntax-nullish-coalescing-operator @radix-ui/react-use-escape-keydown remark-stringify
@babel/plugin-transform-block-scoping text-decoder @types/use-sync-external-store pretty-ms on-headers
@babel/plugin-transform-for-of @types/geojson @supabase/realtime-js require-main-filename mrmime xml-naming jest-snapshot
@babel/plugin-transform-arrow-functions @babel/plugin-transform-parameters redux @supabase/functions-js tinypool
@supabase/supabase-js @types/qs @babel/helper-define-polyfill-provider @vercel/oidc isobject regexpu-core which-module
mdast-util-mdxjs-esm @babel/plugin-transform-async-to-generator tagged-tag fast-string-width jest-watcher @types/json5
@js-sdsl/ordered-map json-schema-to-ts jest-resolve is-extendable eslint-config-prettier @smithy/protocol-http
reflect-metadata wordwrap @supabase/storage-js dir-glob @standard-schema/utils mdast-util-mdx-expression fast-equals
@radix-ui/react-toggle @babel/plugin-syntax-optional-chaining regenerate-unicode-properties socks-proxy-agent
@radix-ui/react-separator effect @radix-ui/react-collapsible arrify @babel/plugin-transform-class-properties
@babel/plugin-transform-optional-chaining escodegen @babel/plugin-transform-shorthand-properties victory-vendor
@babel/plugin-transform-unicode-regex parse-ms @babel/helper-wrap-function jest-config language-subtag-registry
@webassemblyjs/wast-printer @webassemblyjs/wasm-parser @vitest/coverage-v8 @webassemblyjs/wasm-gen @webassemblyjs/wasm-edit
@webassemblyjs/utf8 @types/stack-utils motion-dom loader-utils postcss-load-config recharts @inquirer/prompts
@babel/helper-remap-async-to-generator cookie-es decimal.js-light ast-types-flow react-hook-form @aws-crypto/util
eslint-plugin-jsx-a11y damerau-levenshtein make-error @radix-ui/react-checkbox hast-util-to-jsx-runtime consola
babel-plugin-polyfill-regenerator language-tags requires-port oxc-resolver motion-utils @webassemblyjs/ast
@webassemblyjs/helper-wasm-bytecode node-exports-info spdx-license-ids eslint-import-resolver-typescript
@aws-sdk/util-endpoints regenerate @protobufjs/path @jest/source-map @babel/plugin-transform-nullish-coalescing-operator
unicode-match-property-value-ecmascript jest-leak-detector @babel/plugin-transform-template-literals process
@webassemblyjs/leb128 @webassemblyjs/wasm-opt @webassemblyjs/helper-buffer @babel/plugin-transform-regenerator xml2js
@babel/plugin-transform-named-capturing-groups-regex @radix-ui/react-switch atomic-sleep minimalistic-assert
@webassemblyjs/helper-api-error @babel/plugin-syntax-object-rest-spread @babel/plugin-transform-private-methods
@jest/reporters resolve-cwd @webassemblyjs/helper-wasm-section @aws-crypto/sha256-js readdir-glob jest-each
@webassemblyjs/floating-point-hex-parser compression chrome-trace-event jest-runner import-local html-entities min-indent
@jest/test-sequencer unicode-property-aliases-ecmascript ansis es-abstract-get @babel/plugin-syntax-class-properties recast
@istanbuljs/load-nyc-config @xtuc/ieee754 normalize-url is-document.all dotenv-expand empathic detect-newline
standardwebhooks @radix-ui/react-avatar @babel/plugin-transform-async-generator-functions babel-plugin-polyfill-corejs2
@babel/plugin-transform-private-property-in-object powershell-utils jest-changed-files @webassemblyjs/ieee754
@babel/plugin-transform-object-rest-spread jest-resolve-dependencies lazystream @jest/globals
unicode-match-property-ecmascript jest-docblock secure-json-parse string.prototype.includes react-redux deep-extend emittery
jest-runtime compressible @babel/plugin-syntax-optional-catch-binding @babel/plugin-syntax-async-generators
@babel/plugin-syntax-numeric-separator @noble/ciphers @babel/plugin-syntax-json-strings events-universal v8-to-istanbul
unicode-canonical-property-names-ecmascript client-only sucrase @typescript/typescript-linux-x64 big-integer
@babel/plugin-transform-class-static-block @parcel/watcher pdfjs-dist synckit
@babel/plugin-syntax-logical-assignment-operators @swc/core @babel/plugin-transform-optional-catch-binding
@webassemblyjs/helper-numbers uglify-js @inquirer/select @xtuc/long environment
@babel/plugin-transform-export-namespace-from style-to-js jest-circus jest-cli @radix-ui/react-accordion iceberg-js
node-gyp-build-optional-packages regjsgen retry-request react-markdown @jest/expect fast-sha256 preact @jest/core
@stablelib/base64 @tailwindcss/postcss @aws-sdk/util-user-agent-node d3-dispatch @babel/plugin-syntax-top-level-await
read-pkg quick-lru @radix-ui/react-radio-group @types/prop-types @babel/plugin-transform-logical-assignment-operators
ast-v8-to-istanbul @radix-ui/react-scroll-area is-bun-module @types/tough-cookie @sentry/node @inquirer/input
@aws-sdk/middleware-user-agent @keyv/serialize ts-node through2 immutable luxon ts-algebra @tootallnate/once
exponential-backoff @babel/plugin-syntax-import-meta @inquirer/checkbox clean-stack import-meta-resolve
@radix-ui/react-progress @smithy/util-middleware pluralize duplexify babel-preset-current-node-syntax log-update
@babel/plugin-transform-spread @babel/plugin-transform-literals react-router-dom walker handlebars @types/jest inquirer
bare-path @graphql-tools/utils glob-to-regexp @jest/pattern openai msgpackr d3-selection @pkgr/core @napi-rs/canvas
supports-hyperlinks d3-geo serialize-javascript @babel/plugin-syntax-private-property-in-object @bramus/specificity
@radix-ui/react-alert-dialog @babel/plugin-transform-computed-properties sonner serialize-error through p-queue
@inquirer/rawlist @inquirer/password @oxc-resolver/binding-linux-x64-gnu bare-fs highlight.js msgpackr-extract listr2
@babel/plugin-syntax-bigint ts-interface-checker commondir @babel/plugin-syntax-class-static-block makeerror
@babel/plugin-transform-function-name @babel/preset-env @inquirer/search html-url-attributes collect-v8-coverage miniflare
memoize-one @radix-ui/react-toggle-group dom-helpers bare-stream @radix-ui/react-slider @inquirer/expand
@octokit/request-error @aws-sdk/middleware-host-header @pinojs/redact @babel/plugin-transform-sticky-regex diff-sequences
d3-drag ts-dedent d3-zoom @aws-sdk/region-config-resolver terser-webpack-plugin @inquirer/number @inquirer/editor workerd
node-forge @supabase/phoenix @babel/plugin-transform-property-literals @babel/plugin-transform-member-expression-literals
@smithy/node-config-provider @tsconfig/node14 @swc/types is-arguments find-cache-dir @polka/url hoist-non-react-statics
d3-transition @sec-ant/readable-stream @aws-sdk/middleware-logger ohash @babel/plugin-transform-react-jsx is-generator-fn
widest-line html-void-elements w3c-keyname @next/eslint-plugin-next stream-shift @babel/plugin-transform-modules-systemjs
@smithy/smithy-client @tsconfig/node10 @opentelemetry/exporter-trace-otlp-http totalist
@aws-sdk/middleware-recursion-detection node-gyp @babel/plugin-transform-modules-umd
@babel/plugin-transform-exponentiation-operator @fastify/busboy @aws-sdk/util-user-agent-browser cssom string-argv
@sentry/browser @smithy/middleware-stack @babel/plugin-transform-object-super define-property robust-predicates
resolve.exports uint8array-extras @tanstack/virtual-core @hookform/resolvers react-transition-group devtools-protocol
lodash.uniq @babel/plugin-transform-typeof-symbol @tsconfig/node16 teeny-request lower-case memfs token-types bare-url
@swc/counter @radix-ui/react-hover-card @babel/plugin-transform-modules-amd oxlint inflight react-day-picker
@tsconfig/node12 redux-thunk @babel/plugin-transform-dotall-regex strtok3 @babel/plugin-transform-duplicate-keys anynum
layout-base hastscript v8-compile-cache-lib @babel/plugin-proposal-private-property-in-object tunnel-agent
@babel/plugin-syntax-import-assertions husky @babel/plugin-transform-block-scoped-functions @octokit/request lowercase-keys
@smithy/util-hex-encoding cross-fetch lodash.isequal @smithy/util-base64 @octokit/endpoint
@babel/plugin-transform-reserved-words @babel/plugin-transform-react-display-name acorn-import-attributes
hast-util-parse-selector tweetnacl @babel/plugin-bugfix-safari-id-destructuring-collision-in-function-expression
proper-lockfile spdx-correct @types/mime vite-node @babel/plugin-transform-new-target stdin-discarder async-retry
@cloudflare/workerd-linux-64 @noble/curves @napi-rs/canvas-linux-x64-gnu @cacheable/utils cose-base no-case moment
@opentelemetry/sdk-trace-node @msgpackr-extract/msgpackr-extract-linux-x64
@babel/plugin-bugfix-v8-spread-parameters-in-optional-chaining @smithy/middleware-endpoint @parcel/watcher-linux-x64-glibc
@radix-ui/react-context-menu @smithy/property-provider @babel/plugin-transform-unicode-escapes postcss-import hashery
stable-hash validate-npm-package-license run-async @jest/diff-sequences @types/d3-selection @radix-ui/react-navigation-menu
@reduxjs/toolkit url-parse lodash.defaults @smithy/url-parser @swc/core-linux-x64-gnu @smithy/middleware-serde
@octokit/plugin-paginate-rest linkify-it gtoken tw-animate-css read-cache denque @babel/plugin-transform-numeric-separator
@octokit/core @smithy/util-stream @sentry/conventions @aws-crypto/supports-web-crypto promise @aws-crypto/sha256-browser
@babel/preset-modules drizzle-orm postcss-nested change-case p-cancelable is-in-ssh cacheable lodash.memoize
universal-user-agent @octokit/graphql is-unsafe cli-table3 p-finally @sentry/opentelemetry enquirer fb-watchman duplexer2
@babel/plugin-transform-unicode-property-regex citty classnames querystringify wrangler
@babel/plugin-transform-dynamic-import @emotion/memoize @smithy/middleware-retry uc.micro d3-delaunay prismjs
perfect-debounce @shikijs/types @types/resolve cacheable-request @smithy/shared-ini-file-loader @clack/core astral-regex
@smithy/config-resolver @keyv/bigmap qified loader-runner @smithy/hash-node @smithy/util-retry aggregate-error unenv
@babel/plugin-bugfix-v8-static-class-fields-redefine-readonly text-table npm-package-arg @types/d3-transition
@babel/plugin-transform-json-strings @babel/plugin-transform-unicode-sets-regex
@babel/plugin-transform-react-jsx-development @smithy/util-defaults-mode-node @types/d3-geo @clack/prompts @types/semver
turbo responselike @tokenizer/token node-abi invariant @azure/msal-common @radix-ui/react-aspect-ratio @types/d3-zoom
@radix-ui/react-toast @octokit/auth-token @smithy/invalid-dependency eslint-config-next ua-parser-js @types/jsonwebtoken
before-after-hook @types/eslint @tokenizer/inflate cli-boxes thread-stream graphemer katex performance-now
@tanstack/react-virtual dot-case @google-cloud/promisify @radix-ui/react-menubar
@babel/plugin-transform-react-pure-annotations @shikijs/langs delaunator @smithy/middleware-content-length
@aws-sdk/util-locate-window dateformat @edsdk/n1ed-react @babel/plugin-transform-explicit-resource-management
@open-draft/deferred-promise @types/d3-time-format @types/uuid @smithy/util-defaults-mode-browser cacache mkdirp-classic
bplist-parser ioredis @shikijs/themes libphonenumber-js proto3-json-serializer @smithy/util-uri-escape @types/d3-format
@shikijs/engine-oniguruma @ts-morph/common @smithy/util-endpoints at-least-node @date-fns/tz ts-morph @types/d3-drag
babel-plugin-macros camelcase-css @jest/get-type component-emitter js-cookie @cacheable/memory fast-diff concat-stream
google-gax @dnd-kit/utilities hast-util-to-html @jsonjoy.com/buffers @dnd-kit/accessibility streamsearch
@smithy/util-body-length-browser underscore interpret busboy @dnd-kit/core @babel/plugin-transform-runtime
@smithy/querystring-builder @babel/plugin-transform-regexp-modifiers is-node-process @emotion/unitless @vue/shared
@modelcontextprotocol/core @ai-sdk/gateway @opentelemetry/exporter-logs-otlp-http
@babel/plugin-bugfix-firefox-class-in-computed-class-key @cloudflare/unenv-preset jest-pnp-resolver postcss-js
@octokit/plugin-rest-endpoint-methods @esbuild/linux-arm64 @next/swc-linux-x64-musl parse5-htmlparser2-tree-adapter unzipper
@cloudflare/kv-asset-handler @electric-sql/pglite @babel/plugin-syntax-unicode-sets-regex didyoumean fd-slicer
@borewit/text-codec is-regexp @tanstack/store @unrs/resolver-binding-linux-x64-musl qrcode giget tabbable @dnd-kit/sortable
@babel/plugin-syntax-decorators @ioredis/commands big.js @shikijs/core pretty-bytes punycode.js @img/sharp-wasm32
drizzle-kit prosemirror-view @babel/plugin-transform-duplicate-named-capturing-groups-regex is-typedarray vfile-location
@opentelemetry/exporter-metrics-otlp-http d3-hierarchy @babel/plugin-bugfix-safari-class-field-initializer-scope is-windows
form-data-encoder @oxc-parser/binding-linux-x64-musl @jsonjoy.com/util hast-util-from-parse5 filelist websocket-driver
@babel/plugin-proposal-decorators @smithy/util-body-length-node create-require cacheable-lookup @posthog/core
@google-cloud/paginator http2-wrapper @bufbuild/protobuf lodash.escaperegexp youch @oxlint/binding-linux-x64-gnu
@prisma/get-platform walk-up-path lint-staged web-namespaces seroval is-reference shiki @smithy/querystring-parser
code-block-writer yoctocolors-cjs simple-swizzle @sentry/react @hapi/hoek @emotion/hash markdown-it base64-arraybuffer
joycon destr orderedmap error-stack-parser @shikijs/engine-javascript d3-quadtree read-pkg-up faye-websocket
error-stack-parser-es dijkstrajs @capcut/jianying-mcp @humanwhocodes/config-array d3-force @jsonjoy.com/base64 @prisma/debug
@asamuzakjp/nwsapi http-parser-js redis-errors prosemirror-keymap @smithy/service-error-classification @tanstack/react-store
vscode-languageserver-types @vue/compiler-dom lodash.clonedeep agentkeepalive traverse @jsonjoy.com/codegen
prosemirror-state mdurl typedarray rope-sequence nodemailer rechoir @tanstack/table-core @shikijs/vscode-textmate
d3-scale-chromatic stringify-object @nolyfill/is-core-module @sentry/cli stackframe @react-native/normalize-colors
@types/jsdom @types/cors map-obj @humanwhocodes/object-schema crypto-random-string @vue/compiler-core @types/graceful-fs
websocket-extensions postgres @jsonjoy.com/json-pointer spdx-exceptions @jsonjoy.com/json-pack @speed-highlight/core
whatwg-fetch @storybook/react-dom-shim @tiptap/core image-size socket.io-parser simple-get three prosemirror-gapcursor
@drizzle-team/brocli @types/node-fetch @emotion/is-prop-valid stack-trace @ampproject/remapping youch-core seroval-plugins
@poppinss/dumper @opentelemetry/exporter-trace-otlp-proto prosemirror-tables @angular-devkit/core @poppinss/exception
prosemirror-transform prosemirror-history @turbo/linux-64 lodash.groupby unique-string boxen file-uri-to-path
@opentelemetry/otlp-grpc-exporter-base fsevents @tanstack/react-table @aws-crypto/crc32 iterator.prototype fast-copy
@tiptap/extension-text @aws-sdk/s3-request-presigner camel-case @babel/preset-react @puppeteer/browsers @npmcli/fs
on-exit-leak-free @formatjs/icu-skeleton-parser motion vscode-jsonrpc react-fast-compare happy-dom
@smithy/util-config-provider deep-equal bindings @workflow/serde @szmarczak/http-timer outvariant @sentry/server-utils
quick-format-unescaped @peculiar/asn1-schema @formatjs/icu-messageformat-parser @napi-rs/lzma-linux-x64-gnu
make-fetch-happen multipasta @posthog/types simple-concat @tiptap/extension-document humanize-ms @mswjs/interceptors
object-is minipass-fetch eslint-plugin-prettier @tiptap/extension-paragraph d3-dsv @types/eslint-scope @poppinss/colors
pvutils storybook @pdf-lib/upng @tiptap/extension-bold @formatjs/fast-memoize validator is-descriptor @vue/compiler-sfc
cheerio stubs stream-events @aws-sdk/checksums i18next @tiptap/pm err-code lodash.flatten winston fecha cross-env
is-installed-globally pvtsutils resolve-alpn @sentry/replay css-loader @opentelemetry/exporter-trace-otlp-grpc asn1js
@storybook/icons pino-pretty plist get-port param-case linkifyjs detect-node vscode-uri winston-transport asn1.js
@expo/json-file json-stringify-safe fastest-levenshtein @tiptap/extension-hard-break logform @tiptap/extension-code
@types/http-cache-semantics next-themes d3-brush deepmerge-ts engine.io-parser d3-axis @tiptap/extension-strike
@tiptap/extension-italic @vue/compiler-ssr oniguruma-to-es strip-literal d3-random hookable help-me crossws regex
prosemirror-schema-list global-prefix @opentelemetry/exporter-zipkin hast-util-raw proto-list regex-recursion valibot
d3-polygon server-only @opentelemetry/instrumentation-http @tiptap/extension-heading @floating-ui/react
@types/normalize-package-data @esbuild-kit/core-utils @esbuild-kit/esm-loader formidable d3-contour promise-retry
@formatjs/intl-localematcher @tiptap/extension-floating-menu stacktrace-parser tunnel node-fetch-native safe-regex2
redis-parser hast-util-to-parse5 @storybook/react parse5-parser-stream detect-indent @tiptap/extension-bubble-menu
snake-case stripe bun-types lodash.isfunction regex-utilities @types/d3-force @opentelemetry/propagator-b3 triple-beam
get-uri @types/d3-hierarchy @types/d3-scale-chromatic @pdf-lib/standard-fonts cluster-key-slot puppeteer-core
@storybook/global fs-monkey @types/d3-delaunay @tiptap/extension-link verkit atomically pdf-lib d3-chord @google/genai
degenerator @emotion/weak-memoize quansync lodash.difference common-tags @sentry/browser-utils @sentry/cli-linux-x64
@dabh/diagnostics d3-fetch ts-jest @emotion/utils @tiptap/extension-underline lodash.union @tiptap/extension-blockquote
minipass-collect cron-parser prettier-linter-helpers react-docgen loglevel @types/d3-quadtree @tiptap/extension-code-block
basic-ftp @aws-sdk/middleware-flexible-checksums @hapi/topo @tiptap/extension-list-item @tiptap/extension-bullet-list
@modelcontextprotocol/server @tiptap/extension-dropcursor @whatwg-node/promise-helpers postcss-modules-extract-imports
@tiptap/extension-ordered-list kuler pac-proxy-agent strict-event-emitter global-modules @types/d3-polygon headers-polyfill
one-time npm-normalize-package-bin @types/triple-beam @emotion/cache superagent @types/d3-fetch @socket.io/component-emitter
duplexer @smithy/util-waiter enabled @sentry/feedback fs-minipass @tiptap/extension-gapcursor
postcss-modules-local-by-default fast-decode-uri-component text-hex node-abort-controller @protobufjs/inquire
@sentry/node-core copy-anything @smithy/abort-controller @types/d3-brush @smithy/eventstream-codec @opencode-ai/plugin
postcss-modules-scope pac-resolver @types/d3 @opentelemetry/exporter-logs-otlp-proto blake3-wasm acorn-import-phases fn.name
@chevrotain/types @rollup/plugin-commonjs icss-utils netmask @tiptap/starter-kit debounce http-proxy @mdx-js/react
decode-uri-component pascal-case @types/d3-axis defer-to-connect minipass-flush selderee isbot @emotion/sheet
@types/d3-random oniguruma-parser html-to-text @opentelemetry/exporter-metrics-otlp-proto react-resizable-panels
global-directory @base-ui/utils @emotion/serialize proxy-agent @smithy/eventstream-serde-node metro-source-map
@iconify/types @babel/plugin-syntax-dynamic-import metro-runtime ansi-align oxfmt @types/d3-dsv terminal-link
@sentry/replay-canvas clone-deep parseley shallow-clone react-docgen-typescript metro-symbolicate
@selderee/plugin-htmlparser2 github-from-package @fast-csv/format @radix-ui/react-toolbar rehype-raw
@babel/plugin-syntax-flow @azure/core-rest-pipeline @opencode-ai/sdk peberminta @opentelemetry/instrumentation-pg
find-my-way minipass-pipeline kysely unbash chromium-bidi intl-messageformat fast-querystring @angular-devkit/schematics
@tiptap/extensions @babel/plugin-transform-flow-strip-types @braintree/sanitize-url globrex adm-zip
eslint-plugin-react-refresh jest-environment-jsdom @base-ui/react registry-auth-token fast-csv metro-config buffers
@types/d3-contour connect @firebase/util fd-package-json @types/parse-json expand-template @types/d3-dispatch lodash.isnil
metro chainsaw @lukeed/csprng prebuild-install @storybook/builder-vite vscode-languageserver-protocol jsonpointer
napi-build-utils metro-cache @antfu/install-pkg @azure/abort-controller stream-buffers http-proxy-middleware @fast-csv/parse
@azure/msal-node fstream @azure/core-auth @tiptap/extension-list @types/doctrine @tiptap/react multer bs-logger
metro-transform-plugins metro-resolver metro-core @types/yauzl emojis-list binary minipass-sized lodash.isundefined
@aws-sdk/middleware-expect-continue js-base64 metro-minify-terser brotli @aws-sdk/middleware-ssec metro-cache-key
@tailwindcss/oxide-wasm32-wasi @peculiar/utils @opentelemetry/propagator-jaeger @aws-crypto/sha1-browser lodash.throttle
metro-file-map metro-transform-worker encoding isomorphic-ws d3-sankey postcss-modules-values typedarray-to-buffer
@types/whatwg-mimetype @types/mdx vitefu metro-babel-transformer flow-parser launch-editor @tanstack/router-core
forwarded-parse buffer-indexof-polyfill @aws-sdk/client-sts @azure/core-util @emotion/babel-plugin astring
@internationalized/number @discoveryjs/json-ext @firebase/component urlpattern-polyfill devalue @azure/msal-browser
@iconify/utils embla-carousel cookiejar @smithy/eventstream-serde-browser @types/aws-lambda
@aws-sdk/middleware-bucket-endpoint @aws-sdk/client-sso @apidevtools/json-schema-ref-parser
@aws-sdk/middleware-location-constraint colors randombytes builtin-modules stream-browserify csv-parse unique-slug
unique-filename @opentelemetry/exporter-logs-otlp-grpc @radix-ui/react-accessible-icon
@opentelemetry/exporter-metrics-otlp-grpc @sentry/bundler-plugins @jest/snapshot-utils @vitest/ui formdata-node
@azure/logger systeminformation @emotion/react @tanstack/history embla-carousel-reactive-utils exceljs xdg-basedir
@radix-ui/react-form @parcel/watcher-linux-x64-musl @open-draft/logger throttleit isbinaryfile
@opentelemetry/instrumentation-undici cytoscape @tanstack/react-router concurrently query-string @opentelemetry/sdk-node
@smithy/md5-js @tiptap/extension-list-keymap slugify @smithy/eventstream-serde-config-resolver ajv-draft-04 url-join
@emotion/use-insertion-effect-with-fallbacks hash.js points-on-curve @types/pg-pool buffer-image-size fastify-plugin
babel-loader cheerio-select radix-ui webpack-dev-middleware toad-cache github-slugger rettime @aws-sdk/credential-providers
@firebase/logger append-field @radix-ui/react-password-toggle-field fast-json-stringify throat
vscode-languageserver-textdocument @radix-ui/react-one-time-password-field node-emoji @tiptap/extension-horizontal-rule
@opentelemetry/exporter-prometheus ofetch @mermaid-js/parser @storybook/addon-docs @opentelemetry/sql-common bcrypt-pbkdf
domexception tsconfck uncrypto table input-otp css-line-break roughjs @opentelemetry/redis-common compare-versions
basic-auth @babel/highlight embla-carousel-react @react-native/codegen @tootallnate/quickjs-emscripten upath mermaid
index-to-position style-loader functional-red-black-tree @aws-sdk/credential-provider-cognito-identity @google-cloud/storage
debounce-fn @biomejs/biome @octokit/plugin-request-log os-tmpdir oauth4webapi sha.js until-async @openai/codex
@joshwooding/vite-plugin-react-docgen-typescript @webcontainer/env typed-query-selector conventional-commits-parser
@asamuzakjp/generational-cache unstorage @azure/core-client jsonparse text-segmentation @graphql-typed-document-node/core
micromark-util-edit-map babel-plugin-syntax-hermes-parser react-i18next needle extract-zip hast-util-to-text posthog-js
@azure/core-tracing fontkit exit-x formatly crypto-js @octokit/rest @axe-core/playwright nullthrows supertest
@expo/config-plugins cytoscape-cose-bilkent @shikijs/primitive @types/statuses dagre-d3-es load-json-file utrie is-what
@graphql-tools/merge @opentelemetry/instrumentation-mongodb hast-util-is-element crelt @storybook/react-vite extsprintf
to-buffer points-on-path @opentelemetry/instrumentation-mysql acorn-globals colord @napi-rs/canvas-linux-x64-musl
@isaacs/ttlcache is-network-error @opentelemetry/instrumentation-ioredis unist-util-remove-position khroma @types/pako
@expo/plist lodash.sortby @tailwindcss/typography @internationalized/date @typespec/ts-http-runtime create-jest
@types/fs-extra pidtree @swc/core-linux-x64-musl is-url @opentelemetry/instrumentation-hapi react-smooth clone-response
temp-dir object-treeify registry-url @types/ssh2 query-selector-shadow-dom @types/validator @vue/reactivity hachure-fill
vite-tsconfig-paths mustache @rollup/plugin-node-resolve meshoptimizer gzip-size recharts-scale webpack-merge is-property
@prisma/fetch-engine papaparse fork-ts-checker-webpack-plugin @nestjs/common
@babel/plugin-bugfix-safari-rest-destructuring-rhs-array @types/request config-chain prisma @graphql-tools/schema
html2canvas modern-tar @prisma/engines babel-dead-code-elimination moment-timezone @actions/http-client @types/qrcode
engine.io configstore @types/react-transition-group chrome-launcher @oxfmt/binding-linux-x64-gnu @peculiar/asn1-ecc
@aws-crypto/crc32c webdriver-bidi-protocol socket.io @better-auth/utils generate-function openid-client mysql2
@types/caseless jwt-decode html-parse-stringify clean-css @peculiar/asn1-x509 @npmcli/agent url-template @types/linkify-it
@firebase/database-types @opentelemetry/instrumentation-kafkajs @so-ric/colorspace @opentelemetry/instrumentation-dataloader
@aws-sdk/util-arn-parser is-module @opentelemetry/instrumentation-express safe-regex @opentelemetry/instrumentation-amqplib
lighthouse-logger @types/js-yaml @biomejs/cli-linux-x64 @opentelemetry/instrumentation-knex tsyringe @prisma/engines-version
@svgr/core @svgr/babel-plugin-transform-react-native-svg @types/three @types/markdown-it @peculiar/asn1-pkcs8
@svgr/babel-plugin-svg-em-dimensions @svgr/babel-plugin-replace-jsx-attribute-value @peculiar/asn1-pfx @peculiar/asn1-pkcs9
hast-util-sanitize mnemonist @firebase/auth-interop-types void-elements filter-obj @svgr/plugin-jsx json-parse-better-errors
@smithy/hash-blob-browser openapi-types @yarnpkg/lockfile @tweenjs/tween.js @opentelemetry/instrumentation-mongoose
color-support path-data-parser normalize-range @faker-js/faker @peculiar/x509 @svgr/babel-preset @google-cloud/projectify
classcat cytoscape-fcose @firebase/app-types @smithy/hash-stream-node @opentelemetry/instrumentation-mysql2 @ai-sdk/openai
comment-json yaml-ast-parser anser @nestjs/core prosemirror-inputrules es6-error external-editor @azure/identity
@vue/runtime-dom @oxc-resolver/binding-linux-x64-musl @react-email/render @prisma/client
@opentelemetry/instrumentation-graphql @peculiar/asn1-x509-attr @vue/server-renderer @smithy/eventstream-serde-universal
@opentelemetry/instrumentation-koa prosemirror-model @csstools/selector-specificity googleapis-common warning local-pkg
@peculiar/asn1-rsa light-my-request @firebase/database @types/webxr quickselect minimizer-webpack-plugin @vue/runtime-core
bplist-creator @firebase/app-check-interop-types @svgr/babel-plugin-transform-svg-component
@svgr/babel-plugin-add-jsx-attribute @vitest/browser socket.io-adapter @types/keyv @svgr/hast-util-to-babel-ast regexp-tree
@upsetjs/venn.js @react-native/js-polyfills @firebase/database-compat html-minifier-terser engine.io-client xcode
@expo/config @opentelemetry/instrumentation-tedious @expo/config-types @opentelemetry/instrumentation-generic-pool
camelcase-keys buffer-equal-constant-time @opentelemetry/instrumentation-lru-memoizer @peculiar/asn1-csr
@opentelemetry/instrumentation-fs @aws-sdk/middleware-websocket jpeg-js conventional-changelog-angular bare-os es6-promise
@opentelemetry/instrumentation-connect iterare @peculiar/asn1-cms named-placeholders @remix-run/router array-timsort
obliterator @redis/client rehype-sanitize @aws-sdk/client-bedrock-runtime xdg-app-paths iron-webcrypto limiter
encoding-sniffer @react-native/babel-plugin-codegen xpath @svgr/babel-plugin-remove-jsx-attribute
@svgr/babel-plugin-remove-jsx-empty-expression crypt charenc @formatjs/ecma402-abstract @react-native/dev-middleware des.js
cssnano @vercel/cli-config @jest/create-cache-key-function @fastify/error untildify helmet find-root oxlint-tsgolint
@jsdevtools/ono semver-compare svg-parser is-ci lightningcss-linux-arm64-gnu core-js-pure postcss-safe-parser
aws-ssl-profiles selfsigned opener use-isomorphic-layout-effect @svgr/babel-plugin-svg-dynamic-title
json-schema-ref-resolver fastify @fastify/merge-json-schemas @types/cookiejar postcss-calc @dotenvx/dotenvx
@mapbox/node-pre-gyp hast-util-from-html @xyflow/system queue verror remove-trailing-separator jwks-rsa
@react-native/debugger-frontend @types/minimatch @types/superagent react-reconciler @aws-sdk/eventstream-handler-node
envinfo @opentelemetry/configuration repeat-string proxy-agent-negotiate @fastify/fast-json-stringify-compiler
@react-types/shared import-lazy @volar/source-map thingies @tanstack/router-plugin @types/supertest assert-plus wildcard
dezalgo @fastify/ajv-compiler camelize avvio @types/mdurl graphql-tag yocto-spinner react-devtools-core @expo/env lru.min
http-signature @opentelemetry/instrumentation-redis dependency-graph @types/set-cookie-parser simple-update-notifier
@prisma/config @tanstack/router-utils tree-dump @actions/core json-with-bigint postcss-discard-empty @ai-sdk/anthropic
date-fns-jalali abstract-logging @whatwg-node/fetch aproba postcss-loader map-cache react-native @azure/core-lro
split-on-first flow-estree hyperdyperid posthog-node earcut unicode-trie isstream strict-uri-encode @popperjs/core
@whatwg-node/node-fetch async-lock @smithy/uuid postcss-discard-comments fault xmlhttprequest-ssl @xyflow/react lowlight
unist-util-find-after redis postcss-merge-rules sshpk @expo/image-utils marky style-mod browserify-zlib fuzzysort
@tanstack/router-generator @azure/core-paging dashdash simple-plist prosemirror-commands @react-native/gradle-plugin jspdf
@types/long @actions/io postcss-merge-longhand @types/methods assert postcss-minify-params @cloudflare/workers-types
@better-fetch/fetch postcss-normalize-whitespace @volar/typescript postcss-minify-font-values postcss-colormin
postcss-normalize-url getpass postcss-unique-selectors postcss-minify-gradients @react-native/virtualized-lists
postcss-reduce-transforms postcss-minify-selectors lodash.get @types/stats.js postcss-discard-overridden mongodb
socket.io-client svg-pathdata @tanstack/virtual-file-routes postcss-discard-duplicates cpu-features npmlog elkjs
@volar/language-core @kwsites/file-exists css-to-react-native @fastify/forwarded @babel/helper-split-export-declaration
relateurl @react-native/community-cli-plugin is-retry-allowed find-up-simple @actions/exec stylehacks estree-util-visit
fast-png hash-base @paralleldrive/cuid2 expand-tilde auto-bind @modelcontextprotocol/client cssnano-preset-default
@fastify/proxy-addr iobuffer postcss-normalize-display-values postcss-normalize-timing-functions postcss-normalize-unicode
is-accessor-descriptor postcss-normalize-positions postcss-normalize-charset @jridgewell/set-array shallowequal
postcss-reduce-initial postcss-normalize-repeat-style lru-memoizer postcss-ordered-values micromark-extension-mdx-jsx
@blazediff/core @types/cacheable-request postcss-convert-values aws-sign2 @types/raf gauge lodash.isarguments
are-we-there-yet micromark-util-events-to-acorn micromark-factory-mdx-expression postcss-svgo nanostores load-esm
prosemirror-changeset common-ancestor-path to-fast-properties glob-to-regex.js @electron/get @slack/types css-color-keywords
caniuse-api stackblur-canvas stubborn-fs npm-pick-manifest buildcheck js-levenshtein @vue/devtools-api
@aws-sdk/client-secrets-manager canvg @aws-sdk/client-sqs @mui/utils tailwindcss-animate tempy unicode-properties
better-call getenv dataloader @scarf/scarf compute-scroll-into-view matcher homedir-polyfill kdbush
conventional-changelog-conventionalcommits ansi-html-community symbol-observable unist-util-position-from-estree
@sentry-internal/feedback rgbcolor @slack/web-api @aws-sdk/middleware-sdk-sqs @expo/require-utils webpack-dev-server
postcss-normalize-string has-values is-data-descriptor get-own-enumerable-property-symbols call-me-maybe @vueuse/shared
@dimforge/rapier3d-compat global-agent @opentelemetry/instrumentation-grpc @types/responselike @better-auth/core
react-error-boundary file-selector @redocly/ajv when-exit mdast-util-mdx @types/cookie better-auth
@graphql-codegen/plugin-helpers @vueuse/core @redocly/openapi-core dns-packet react-dropzone lodash.truncate
@sentry-internal/replay-canvas superjson @stripe/stripe-js fuse.js @better-auth/telemetry bcryptjs @expo/prebuild-config
ignore-walk @npmcli/promise-spawn has-value parse-passwd tsscmp tsutils potpack micromark-extension-mdxjs-esm
resize-observer-polyfill postal-mime klona lodash.snakecase @anthropic-ai/claude-agent-sdk @slack/logger
@rollup/plugin-replace @esbuild/darwin-arm64 @types/luxon cssnano-utils @types/mysql css-declaration-sorter npm-packlist
trim-newlines @redis/json xxhash-wasm jsprim eventemitter2 @vueuse/metadata micromark-extension-mdx-expression
micromark-extension-mdx-md @expo/spawn-async micromark-extension-mdxjs @babel/plugin-proposal-export-default-from
@pnpm/npm-conf sass-loader upper-case mini-css-extract-plugin npm-install-checks @graphql-codegen/visitor-plugin-common
format muggle-string @storybook/addon-a11y @oozcitak/util vscode-languageserver flow-enums-runtime jsc-safe-url
@better-auth/prisma-adapter connect-history-api-fallback sort-keys @types/http-proxy batch @types/d3-chord
@better-auth/drizzle-adapter remark-mdx npm-bundled @jsonjoy.com/fs-node-builtins @jsonjoy.com/fs-snapshot
@jsonjoy.com/fs-node-to-fsa thunky @aws-sdk/client-lambda micromark-extension-math @better-auth/memory-adapter
fast-content-type-parse @oxlint-tsgolint/linux-x64 eslint-utils @redocly/config @mui/types @redis/search @redis/time-series
for-in pkijs @redis/bloom @better-auth/mongo-adapter @jsonjoy.com/fs-node @babel/plugin-syntax-export-default-from
json-stable-stringify serve-index @turf/helpers @microsoft/tsdoc @oozcitak/infra tinycolor2 p-event comment-parser
@aws-sdk/client-dynamodb set-value @npmcli/git @sideway/formula editorconfig pdfkit emoji-regex-xs escape-goat
mongodb-connection-string-url deprecation multicast-dns caseless collapse-white-space attr-accept @pnpm/network.ca-file
@types/jsesc get-own-enumerable-keys @jsonjoy.com/fs-node-utils es-get-iterator tinyqueue @esbuild/win32-x64 p-defer
@aws-sdk/middleware-endpoint-discovery @jsonjoy.com/fs-print @jsonjoy.com/fs-fsa @better-auth/kysely-adapter re2js jsonify
swagger-ui-dist remend @vitest/istanbul-lib-report hyphenate-style-name forever-agent @smithy/chunked-blob-reader-native
chevrotain goober console-control-strings @pnpm/config.env-replace @aws-sdk/util-format-url convert-hrtime @oozcitak/url
@whatwg-node/disposablestack shimmer sanitize-html expo-constants global-dirs @expo/package-manager wide-align xmlbuilder2
base64id @expo/code-signing-certificates @sentry/types portfinder os-paths @sentry-internal/replay morgan @emotion/styled
@oozcitak/dom html-tags @opentelemetry/instrumentation-nestjs-core adler-32 time-span node-mock-http @npmcli/package-json
babel-preset-expo resend openapi-typescript async-mutex shadcn randexp @scure/base @commitlint/types turndown xdg-portable
partial-json @expo/osascript @mapbox/unitbezier openapi-typescript-helpers @react-native/babel-preset
@sentry-internal/browser-utils @smithy/chunked-blob-reader @react-native/debugger-shell class-transformer select-hose
@types/whatwg-url babel-plugin-react-compiler fbjs-css-vars js-beautify has-unicode spdy-transport yoga-layout pprof-format
bytestreamjs @types/glob filesize class-validator jsonpath-plus flatbuffers @types/validate-npm-package-name
@aws-sdk/middleware-eventstream parse-srcset @jsonjoy.com/fs-core expo-modules-autolinking @commitlint/load address
tsconfig-paths-webpack-plugin @tanstack/react-query-devtools html-webpack-plugin @commitlint/resolve-extends
upper-case-first bcp-47-match @acemir/cssom get-port-please @azure/core-http-compat remeda get-value openapi3-ts roarr
@expo/metro-config get-stdin @expo/devcert chart.js birpc querystring @babel/plugin-proposal-class-properties
json-stringify-pretty-compact unbzip2-stream errno hpack.js @types/minimist jquery typebox delegates esbuild-register
array-back tiny-warning expo-asset better-sqlite3 nice-try elliptic expo-file-system uri-js-replace is-absolute ip-regex
expo-modules-core load-tsconfig @one-ini/wasm react-native-safe-area-context graphql-ws openapi-fetch @types/nodemailer
@stoplight/types @commitlint/execute-rule @expo/fingerprint @posthog/browser-common react-stately
@csstools/media-query-list-parser expo-font @lukeed/ms @sentry/vercel-edge hermes-compiler @nestjs/platform-express
@types/bonjour @types/serve-index @dotenvx/primitives arr-union boolean acorn-loose bonjour-service source-map-loader
piscina ecc-jsbn @preact/signals-core babel-plugin-transform-flow-enums @commitlint/config-validator @types/prismjs
constant-case @astrojs/internal-helpers aws4fetch @expo/cli @rolldown/binding-linux-arm64-gnu @types/html-minifier-terser
@babel/helper-function-name @jsep-plugin/regex mammoth @tanstack/query-devtools ts-loader @datadog/pprof @sentry/nextjs
@anthropic-ai/claude-code @expo/sudo-prompt codepage renderkid pretty-error @types/react-reconciler react-aria
@types/sinonjs__fake-timers @commitlint/is-ignored @commitlint/parse @oclif/core linebreak babel-plugin-react-native-web
@tiptap/extension-image is-relative @mdx-js/mdx emojilib sql-escaper @mapbox/point-geometry gl-matrix is-unc-path
resolve-workspace-root onnxruntime-common tinyclip resolve-dir option @aws-sdk/lib-storage @npmcli/redact eslint-plugin-jest
pacote markdown-extensions has-ansi @storybook/csf-plugin croner is-nan heap-js dingbat-to-unicode @expo/xcpretty
@firebase/auth eslint-import-context @commitlint/cli @commitlint/config-conventional @tiptap/extension-placeholder
@tanstack/devtools-event-client @expo/schema-utils cookie-parser protocol-buffers-schema sentence-case next-tick
@sentry/babel-plugin-component-annotate ramda @opentelemetry/instrumentation-winston codemirror inline-style-prefixer
@commitlint/read @oxlint/binding-linux-x64-musl nodemon @commitlint/rules isomorphic.js idb-keyval @svgr/plugin-svgo eciesjs
@vercel/cli-exec strip-bom-string expo-keep-awake @opentelemetry/instrumentation-bunyan @jsep-plugin/assignment
@isaacs/fs-minipass pixelmatch @rushstack/eslint-patch @npmcli/run-script @cfworker/json-schema @aws-sdk/dynamodb-codec
esm-env unicode-emoji-modifier-base css-in-js-utils @ecies/ciphers @internationalized/string dom-converter expo-server
header-case estree-util-attach-comments stream-chain mdast-util-math minimalistic-crypto-utils generic-pool path-case
memory-pager @commitlint/ensure import-from npm-registry-fetch @opentelemetry/resource-detector-azure @expo/metro
sparse-bitfield swap-case @commitlint/lint toposort change-case-all hast-util-to-estree unc-path-regex @commitlint/top-level
jsdoc-type-pratt-parser brorand @types/tedious js-md4 handle-thing filenamify sockjs @vitest/browser-playwright
@commitlint/message touch ignore-by-default http-deceiver @commitlint/to-lines @mongodb-js/saslprep node-html-parser
estree-util-build-jsx parse-png @google-cloud/firestore @codemirror/search lodash.mergewith @codemirror/lang-javascript
pkg-up stable-hash-x @firebase/app @types/connect-history-api-fallback @anthropic-ai/claude-agent-sdk-linux-x64 neotraverse
is-npm hmac-drbg @graphql-tools/executor-common @types/bun es6-symbol es5-ext @mapbox/vector-tile @commitlint/format
minimist-options @azure/storage-blob utila assign-symbols skin-tone bottleneck base-x title-case @electric-sql/pglite-tools
array-ify pumpify webpack-bundle-analyzer estree-util-to-js split react-native-screens cli-progress puppeteer
sanitize-filename @typescript/typescript6 filename-reserved-regex lan-network @opentelemetry/resource-detector-gcp
@chevrotain/utils @babel/helper-simple-access pstree.remy @npmcli/node-gyp @mui/private-theming colorjs.io @types/sockjs
@expo/devtools path-root path-root-regex is-electron path-is-inside @chevrotain/gast @chevrotain/cst-dts-gen @mui/system
es6-iterator @mui/styled-engine cipher-base @aws-sdk/client-cognito-identity compare-func arr-diff @nestjs/testing
@napi-rs/nice @graphql-tools/delegate @vitejs/plugin-vue stream-json @firebase/app-compat warn-once utility-types
react-native-is-edge-to-edge capital-case @babel/runtime-corejs3 scroll-into-view-if-needed @mapbox/tiny-sdf
utf8-byte-length @firebase/analytics copy-webpack-plugin qrcode.react @lezer/common bcp-47 @firebase/storage xml-js
@changesets/types ultrahtml @module-federation/sdk httpxy confusing-browser-globals @vercel/functions
@npmcli/installed-package-contents @lezer/lr firebase libmime truncate-utf8-bytes @firebase/auth-compat
@maplibre/maplibre-gl-style-spec @rollup/plugin-babel preact-render-to-string decamelize-keys @vue/language-core
@firebase/firestore resolve-protobuf-schema @firebase/app-check @sentry/utils copy-to-clipboard @firebase/remote-config
typical @firebase/messaging @oslojs/encoding @vercel/nft @firebase/installations toggle-selection
@opentelemetry/instrumentation-aws-sdk hls.js isomorphic-fetch quickjs-wasi restructure section-matter
@firebase/messaging-compat remove-accents @scalar/helpers gray-matter @firebase/storage-compat @firebase/app-check-compat
@mui/material ripemd160 @tanstack/start-plugin-core date-fns-tz @webgpu/types @tanstack/start-client-core
@esbuild/darwin-x64 find-versions @firebase/functions-compat @firebase/functions @tanstack/start-storage-context
@firebase/firestore-compat @firebase/performance @firebase/firestore-types @graphql-tools/wrap react-native-reanimated
semver-regex hard-rejection @firebase/auth-types sourcemap-codec @opentelemetry/instrumentation-net package-json
@kurkle/color mocha @tiptap/extension-table async-sema @mixmark-io/domino @dnd-kit/modifiers @tanstack/react-start
oauth-sign cross-inspect lightningcss-linux-arm64-musl sentry use-latest-callback @firebase/remote-config-types
chalk-template @tanstack/react-start-client @types/katex property-expr @graphql-tools/batch-execute react-freeze
@sentry/bundler-plugin-core @opentelemetry/instrumentation-runtime-node @firebase/messaging-interop-types
@opentelemetry/instrumentation-pino @tanstack/react-start-server undefsafe @opentelemetry/resource-detector-aws
@firebase/app-check-types @firebase/analytics-compat @firebase/performance-compat seek-bzip @datadog/native-appsec
@module-federation/runtime simple-git @types/multer @firebase/functions-types @aws-sdk/crc64-nvme firebase-admin
@firebase/installations-compat @graphql-tools/relay-operation-optimizer tdigest @graphql-tools/url-loader ts-toolbelt
common-path-prefix @tanstack/start-server-core @firebase/storage-types estree-util-scope parse-filepath @types/phoenix
@sigstore/bundle workerpool @mui/core-downloads-tracker @firebase/webchannel-wrapper styled-components JSONStream
semver-diff @tanstack/react-start-rsc @graphql-tools/executor @firebase/analytics-types recma-stringify @tufjs/models
alien-signals @react-native/assets-registry webpack-node-externals @sigstore/protobuf-specs hpagent stackback
@graphql-tools/executor-http split-string esast-util-from-js @opentelemetry/instrumentation-restify agent-cli-detector
monaco-editor react-native-gesture-handler @codemirror/view recma-build-jsx launder
@opentelemetry/instrumentation-aws-lambda @types/node-forge rehype-recma esast-util-from-estree recma-parse
@opentelemetry/instrumentation-router @opentelemetry/instrumentation-cassandra-driver @sentry/webpack-plugin web-push
recma-jsx @datadog/native-metrics @rollup/rollup-linux-arm64-gnu @types/web-bluetooth @opentelemetry/instrumentation-dns
hast-util-from-dom @firebase/remote-config-compat @babel/helper-environment-visitor @types/papaparse esniff stylelint
@img/sharp-libvips-linux-arm64 seedrandom @opentelemetry/instrumentation-memcached create-hash @sigstore/sign sigstore
@module-federation/error-codes bullmq pbkdf2 polished @img/sharp-linux-arm64 react-native-worklets bintrees
prettier-plugin-tailwindcss tuf-js @opentelemetry/auto-instrumentations-node known-css-properties @graphql-tools/optimize
@sigstore/core @sigstore/tuf @opentelemetry/sdk-trace-web dd-trace @anthropic-ai/claude-code-linux-x64
@datadog/native-iast-taint-tracking @datadog/libdatadog @expo/log-box exit-hook varint @aws-sdk/client-ssm fetchdts
@mapbox/jsonlint-lines-primitives refractor history @tanstack/start-fn-stubs @rollup/plugin-terser
@graphql-tools/graphql-tag-pluck har-validator @tufjs/canonical-json postcss-media-query-parser scule web-worker stat-mode
event-emitter @biomejs/cli-linux-x64-musl @ardatan/relay-compiler @graphql-tools/executor-graphql-ws expo-linking
murmurhash-js promise-inflight @turf/invariant fast-redact @ai-sdk/react opentracing @scure/bip39 @solana/errors
@opentelemetry/resource-detector-container bundle-require @firebase/performance-types
@opentelemetry/instrumentation-socket.io @balena/dockerignore @lezer/json regexpp @expo/router-server react-native-svg
@nestjs/schematics pinkie remark-math @types/google.maps @datadog/wasm-js-rewriter
@opentelemetry/resource-detector-alibaba-cloud hasha @opentelemetry/instrumentation-cucumber findup-sync @lezer/html
throttle-debounce pinkie-promise har-schema @nestjs/mapped-types libqp railroad-diagrams @codemirror/lang-css
@azure-rest/core-client fake-indexeddb @ai-sdk/google discontinuous-range request dockerode @stripe/react-stripe-js
@scure/bip32 @fastify/deepmerge @sigstore/verify @oxc-parser/binding-linux-arm64-gnu @module-federation/runtime-core
@graphql-tools/import encoding-japanese sync-fetch workbox-core @ai-sdk/openai-compatible @graphql-tools/graphql-file-loader
vue-demi @graphql-tools/load dc-polyfill @zkochan/js-yaml @leichtgewicht/ip-codec bare-buffer @electric-sql/pglite-socket
multitars crypto-browserify fast-json-patch html-to-image csv-stringify @expo/local-build-cache-provider sinon
micromark-extension-directive fetch-nodeshim nearley @types/react-test-renderer pdf-parse @dual-bundle/import-meta-resolve
byline vue-router wait-on cli-highlight docker-modem expo-status-bar @react-native/metro-babel-transformer array-unique
@expo/dom-webview @kwsites/promise-deferred eslint-plugin-unused-imports source-map-resolve @graphql-codegen/typescript
svg-tags @vue/devtools-kit is-path-cwd stream-http @google-cloud/common @tiptap/suggestion @supabase/ssr @nuxt/kit
dnssd-advertise react-textarea-autosize rehype-stringify webpack-cli googleapis expo-modules-jsi @expo/metro-runtime
@astrojs/prism @prisma/instrumentation @babel/plugin-proposal-object-rest-spread @types/esrecurse
cosmiconfig-typescript-loader workbox-strategies @actions/github git-raw-commits request-light
@sentry/server-runtime-injection browserify-sign workbox-routing chromium-edge-launcher @vue/devtools-shared
@chevrotain/regexp-to-ast @types/bunyan split-ca builtins p-filter typedarray.prototype.slice strip-comments nlcst-to-string
@turf/meta function-timeout @nestjs/cli probe-image-size @capsizecss/unpack electron mdast-util-definitions @types/memcached
styleq @codemirror/lang-json strip-eof @hapi/address js-tiktoken latest-version @graphql-tools/code-file-loader detect-port
harmony-reflect constants-browserify abitype @aws-sdk/client-kms @jest/environment-jsdom-abstract use-latest @types/nlcst
parse-svg-path platform @graphql-codegen/schema-ast unplugin-utils parse-asn1 diff-match-patch isows @rspack/binding
workbox-build async-exit-hook workbox-cacheable-response retext-smartypants tmp-promise @react-aria/focus lodash.startcase
union-value expand-brackets @types/sanitize-html @tiptap/extension-text-style @types/shimmer @gar/promise-retry
@graphql-codegen/typescript-operations md5.js sponge-case @expo/inline-modules workbox-precaching libbase64 unfetch
mathml-tag-names @esbuild/win32-arm64 solid-js use-composed-ref super-regex workbox-google-analytics astro
@angular-devkit/schematics-cli docker-compose eslint-plugin-storybook buffer-xor miller-rabin @iarna/toml @livekit/protocol
@napi-rs/nice-linux-x64-gnu @envelop/instrumentation @nestjs/swagger @opentelemetry/instrumentation-oracledb domain-browser
@simplewebauthn/server workbox-background-sync @prisma/driver-adapter-utils workbox-broadcast-update browserify-aes
@peculiar/json-schema jmespath micromark-extension-frontmatter object.pick workbox-window hast-util-from-html-isomorphic
console-browserify pseudomap jest-junit @nestjs/config @rspack/core workbox-expiration create-hmac async-limiter
builtin-status-codes @graphql-hive/signal @expo/metro-file-map vue-component-type-helpers png-js jest-watch-typeahead
webcrypto-core @types/dockerode @csstools/selector-resolve-nested fontkitten read-package-up @svgr/webpack topojson-client
standard-navigation parse-node-version file-loader @peculiar/asn1-android prosemirror-markdown @sinonjs/samsam @firebase/ai
is-builtin-module @esbuild/linux-loong64 workbox-range-requests standard-as-callback workbox-streams @peculiar/webcrypto
unpdf @earendil-works/pi-ai expo-router os-browserify @nx/devkit @oxlint/plugins zen-observable workbox-sw expo-secure-store
react-test-renderer extglob @rollup/plugin-json testcontainers mdast-util-frontmatter
@module-federation/webpack-bundler-runtime ast-kit is-in-ci archy graphql-request lodash.flattendeep regenerator-transform
@google-cloud/precise-date flattie @epic-web/invariant react-use-measure @nx/nx-linux-x64-gnu @types/docker-modem
@react-native/metro-config globjoin @aws-sdk/util-utf8-browser @babel/register workbox-navigation-preload axios-retry
meriyah stack-generator @envelop/core @sentry/vite-plugin @graphql-codegen/add
@babel/plugin-transform-react-constant-elements strip-dirs @apm-js-collab/code-transformer read-cmd-shim marked-terminal
@panva/hkdf @simplewebauthn/browser @esbuild/android-arm64 @esbuild/linux-arm @esbuild/linux-ia32 its-fine diffie-hellman
@esbuild/win32-ia32 @scalar/openapi-types @opentelemetry/instrumentation-openai @react-aria/interactions
@cloudflare/vite-plugin @esbuild/freebsd-x64 @prisma/dev @esbuild/freebsd-arm64 @esbuild/openbsd-x64 leaflet
@solana/codecs-core @graphql-tools/executor-legacy-ws zeptomatch properties-reader @esbuild/linux-s390x
@apideck/better-ajv-errors @lovable.dev/vite-plugin-dev-server-bridge sumchecker bufferutil @isaacs/brace-expansion unixify
temporal-spec @esbuild/linux-riscv64 @esbuild/linux-mips64el is-upper-case @babel/helper-hoist-variables https-browserify
@graphql-tools/json-file-loader expo-application @aws-sdk/util-dynamodb vm-browserify @visx/group @astrojs/telemetry
get-func-name @react-email/body hast-util-to-string meros @visx/shape shelljs @visx/curve @datadog/browser-core
@react-email/container @esbuild/android-arm @firebase/data-connect @electron/asar @visx/scale @react-email/head @visx/vendor
@react-email/link react-draggable normalize-svg-path querystring-es3 streamdown os-homedir @react-email/text
@esbuild/linux-ppc64 rehype-harden @module-federation/runtime-tools builder-util-runtime @fontsource-variable/inter
rollup-plugin-visualizer @hapi/pinpoint @react-email/button rehype-katex @esbuild/android-x64 grammex workbox-recipes
public-encrypt browserify-des lower-case-first @yuku-toolchain/types @envelop/types @esbuild/netbsd-x64 tty-browserify
react-select browserify-cipher @esbuild/sunos-x64 @types/hoist-non-react-statics canvas @azure/storage-common
@react-email/row create-ecdh @babel/eslint-parser @octokit/plugin-retry @react-email/hr @aws-sdk/endpoint-cache
@angular-devkit/architect css-functions-list @types/js-cookie vue-eslint-parser better-result svg-arc-to-cubic-bezier
lightningcss-darwin-arm64 expo-splash-screen react-lifecycles-compat rehype-parse graphmatch @react-email/section
@prisma/client-runtime-utils @babel/plugin-proposal-optional-chaining @react-email/column @hapi/formula
@simple-git/argv-parser text-extensions @prisma/query-plan-executor @prisma/studio-core @react-email/html is-yarn-global
@scalar/json-magic browser-stdout @types/offscreencanvas @react-email/components react-icons cmd-shim @react-email/preview
maplibre-gl mixin-deep apache-arrow sort-keys-length resolve-url-loader @react-email/code-block @react-email/img
merge-options echarts kolorist @react-email/tailwind @clerk/shared ext-list @fastify/cors chromatic semifies
@npmcli/name-from-folder @isaacs/balanced-match @react-email/heading postcss-nesting @react-email/markdown
acorn-import-assertions @firebase/installations-types @visx/point is-lower-case sass-embedded piccolore source-map-url
has-yarn tiny-async-pool unctx @levischuck/tiny-cbor abs-svg-path react-native-web detect-file @codemirror/commands
stubborn-utils @xstate/fsm tiny-emitter @react-native-async-storage/async-storage @npmcli/map-workspaces @vercel/blob
@babel/plugin-proposal-nullish-coalescing-operator @graphql-tools/github-loader @flmngr/flmngr-react localforage is-lambda
fontace @lezer/css @vscode/l10n postcss-scss @conventional-changelog/git-client update-notifier @pnpm/exe.linux-x64-musl
@graphql-codegen/core supercluster adjust-sourcemap-loader dargs lodash.kebabcase browserify-rsa bin-links ext-name
@graphql-codegen/cli stylelint-config-recommended zrender @solana/codecs-numbers @graphql-tools/git-loader @types/emscripten
@simple-git/args-pathspec @mui/icons-material expo-glass-effect use-intl @rspack/binding-linux-x64-gnu
@modelcontextprotocol/ext-apps @electron/notarize number-is-nan expo-manifests @google-cloud/pubsub jotai @playwright/mcp
eslint-compat-utils @hapi/tlds regex-parser is-stream-ended @types/lodash-es @zone-eu/mailsplit
es-array-method-boxes-properly stacktrace-gps stacktrace-js expo-updates-interface @tailwindcss/oxide-linux-arm64-gnu
async-listen expo-web-browser make-asynchronous cookies expo-json-utils columnify stable conventional-commits-filter
@graphql-tools/apollo-engine-loader case-sensitive-paths-webpack-plugin @lezer/highlight sqlstring
@octokit/auth-oauth-device eslint-plugin-testing-library lottie-web @types/pdfkit @types/ssh2-streams
@octokit/oauth-authorization-url aws-sdk passport ts-log @prisma/adapter-pg sync-child-process react-pdf state-local
@eslint/compat resolve-url @octokit/oauth-methods @algolia/requester-browser-xhr @monaco-editor/loader @swc/jest
@visx/responsive @react-pdf/stylesheet @vitejs/plugin-react-swc @react-pdf/font sync-message-port @types/readable-stream
@algolia/requester-node-http to-object-path typed-rest-client @hexagon/base64 @esbuild/aix-ppc64 infer-owner
@octokit/auth-oauth-user lit-html @react-pdf/primitives @graphql-codegen/typed-document-node @electron/universal
@earendil-works/pi-telemetry @simple-libs/child-process-utils @sideway/pinpoint fontfaceobserver @algolia/client-common
@monaco-editor/react @astrojs/markdown-satteri @react-pdf/textkit remark @rolldown/plugin-babel @aws-sdk/lib-dynamodb
make-event-props make-cancellable-promise pe-library resedit @react-pdf/fns @visx/event is-absolute-url cachedir svelte
@types/prettier @tiptap/extension-text-align @prisma/streams-local @types/webidl-conversions hyphen @algolia/client-search
mdast-util-newline-to-break zimmerframe @storybook/addon-vitest @manypkg/find-root file-saver randomfill satteri
jsonc-eslint-parser prepend-http @react-aria/utils @rushstack/node-core-library for-own memory-fs source-list-map
code-point-at lodash.uniqby @webpack-cli/serve remark-breaks unset-value @headlessui/react tiny-case base64url
eslint-plugin-import-x eslint-plugin-n ssh-remote-port-forward linkedom object.getownpropertydescriptors @use-gesture/core
expo-notifications @manypkg/get-packages is-text-path keygrip @ai-sdk/mcp conventional-changelog-writer @webpack-cli/info
browser-process-hrtime arr-flatten @react-pdf/types corepack @types/leaflet esrap focus-trap @react-pdf/render ts-pattern
base-64 @vercel/analytics @schummar/icu-type-parser @webpack-cli/configtest @tanstack/match-sorter-utils passport-strategy
web-tree-sitter @types/cookie-parser posix-character-classes @react-pdf/image @use-gesture/react rbush
postcss-resolve-nested-selector from2 yargs-unparser @apm-js-collab/tracing-hooks @sentry-internal/tracing
read-package-json-fast webrtc-adapter @alcalzone/ansi-tokenize css-minimizer-webpack-plugin pause
@opentelemetry/propagator-aws-xray @octokit/auth-oauth-app direction convert-to-spaces langsmith react-native-drawer-layout
@lit/reactive-element string.prototype.codepointat human-id next-intl natural-compare-lite merge-refs pascalcase
@dagrejs/graphlib eslint-plugin-unicorn vue-tsc v8-compile-cache @react-pdf/layout ocache @scalar/types map-visit
http-status-codes regex-not onnxruntime-node @aws-sdk/client-sesv2 requireindex @rollup/rollup-linux-arm64-musl
@datadog/browser-rum-core @maplibre/geojson-vt hsl-to-hex read-yaml-file @expo/sdk-runtime-versions media-engine
semver-truncate lefthook to-regex sass-embedded-linux-x64 hast-util-has-property @types/scheduler @react-pdf/renderer
@xterm/xterm structured-headers @astrojs/compiler-rs dependency-cruiser fastdom y-protocols spark-md5 use-debounce
code-excerpt fromentries lit-element postcss-custom-media raf-schd superstruct @npmcli/move-file @pnpm/exe.linux-arm64
@earendil-works/pi-tui @marijn/find-cluster-break @types/har-format @astrojs/compiler-binding find-yarn-workspace-root
expo-crypto lightningcss-win32-x64-msvc bmp-js @types/sax @types/css-font-loading-module strictdom
@fastify/accept-negotiator @octokit/webhooks-types cache-base app-builder-lib nostics patch-console
opencollective-postinstall repeat-element third-party-web hsl-to-rgb-for-reals timers-browserify builder-util
remove-trailing-spaces object-visit outdent pino-http twilio @aws-sdk/client-cloudwatch-logs collection-visit
istanbul-lib-hook @storybook/addon-links append-transform @octokit/auth-app mdast-util-directive @react-email/font
@visx/grid class-utils utf-8-validate @juggle/resize-observer google-protobuf env-runner react-syntax-highlighter
@repeaterjs/repeater qrcode-generator @agentclientprotocol/sdk canvas-confetti natural-orderby
@babel/plugin-proposal-private-methods promise-limit babel-runtime @dagrejs/dagre safe-json-stringify @lezer/javascript
is-utf8 swc-loader @lexical/list expo-image-loader @codemirror/theme-one-dark serve-handler @graphql-codegen/client-preset
usehooks-ts @algolia/client-analytics universal-github-app-jwt yuku-parser fragment-cache @wry/trie @lukeed/uuid @lezer/yaml
just-diff @algolia/recommend @react-email/code-inline @rolldown/binding-linux-arm64-musl @connectrpc/connect
@npmcli/arborist @lit-labs/ssr-dom-shim @lexical/utils @maplibre/vt-pbf @algolia/client-personalization icu-minify
@babel/plugin-syntax-export-namespace-from array-differ mini-svg-data-uri @volar/language-service @azure/core-xml
@changesets/git better-opn locate-character @sveltejs/acorn-typescript koa-compose @maplibre/mlt @lexical/selection
array-uniq @changesets/parse @changesets/config postcss-custom-properties algoliasearch json-to-pretty-yaml nanomatch
@storybook/theming @unrs/resolver-binding-linux-arm64-gnu just-extend @changesets/cli lexical lazy-val po-parser snapdragon
@react-three/fiber badgin @lexical/clipboard klaw-sync stream-combiner copy-descriptor @changesets/assemble-release-plan
@octokit/plugin-throttling object-copy @changesets/pre static-extend dmg-builder nitro stream-parser memorystream
@rspack/lite-tapable @wry/equality next-intl-swc-plugin-extractor js-md5 @pmmmwh/react-refresh-webpack-plugin
@react-pdf/reconciler next-auth remark-frontmatter http-server snapdragon-node suspend-react eslint-plugin-vue
@electron-internal/extract-zip @pnpm/types @changesets/changelog-git @graphql-codegen/gql-tag-operations
@es-joy/jsdoccomment http-assert @cucumber/messages @lexical/html parse-conflict-json typed-emitter @edge-runtime/primitives
oidc-token-hash p-throttle @changesets/get-dependents-graph @lexical/history electron-publish @azure/keyvault-common
react-colorful mongoose release-zalgo @oxc-project/runtime @edge-runtime/vm @pnpm/exe @lexical/dragon ts-essentials
@earendil-works/pi-agent-core @lexical/text spawn-wrap @vitest/istanbul-lib-coverage i18next-browser-languagedetector
@valibot/to-json-schema unimport am-i-vibing @codemirror/lang-yaml just-diff-apply @swc/cli process-on-spawn
@solid-primitives/static-store @graphql-tools/documents mailparser supabase @solid-primitives/resize-observer
lodash.isobject @fastify/static date-format byte-counter electron-builder postcss-color-functional-notation
postcss-selector-not @changesets/apply-release-plan @types/hammerjs postcss-preset-env @npmcli/metavuln-calculator fuzzy
expo-dev-launcher @isaacs/string-locale-compare @changesets/write uhyphen streamroller postcss-pseudo-class-any-link
@zip.js/zip.js postcss-attribute-case-insensitive @oclif/plugin-help w3c-hr-time @simple-libs/stream-utils
identity-obj-proxy @changesets/read package-hash oxc-transform @ionic/utils-terminal @lexical/rich-text postcss-logical
@vercel/detect-agent command-line-args caching-transform peek-readable @babel/plugin-proposal-numeric-separator
@mediapipe/tasks-vision @astrojs/compiler @shadcn/registry @lexical/link @bruits/satteri-linux-x64-gnu @lexical/markdown
postcss-focus-visible es6-weak-map @apollo/client @solid-primitives/rootless @solid-primitives/event-listener find-replace
@schematics/angular postcss-overflow-shorthand @typescript/typescript-linux-arm64 p-reduce scslre postcss-dir-pseudo-class
postcss-lab-function @mui/x-internals @solid-primitives/utils regexp-ast-analysis default-gateway
postcss-double-position-gradients replace-ext @types/dom-webcodecs postcss-focus-within @langchain/core vite-plugin-svgr
@lexical/table @esbuild/openbsd-arm64 @babel/preset-flow @changesets/errors @lexical/plain-text tippy.js xml-crypto
@xhmikosr/decompress-tar secure-compare @tiptap/extension-mention postcss-custom-selectors node-stream-zip @lezer/markdown
@types/compression p-is-promise istanbul-lib-processinfo json-stringify-nice @codemirror/lint expo-image-picker
@cucumber/gherkin util.promisify farmhash-modern kareem unifont wasm-feature-detect @datadog/libdatadog-extras
snapdragon-util postcss-color-hex-alpha @angular/core javascript-natural-sort multimatch @rushstack/ts-command-line sitemap
constructs @rushstack/terminal @datadog/libdatadog-wasm oauth react-native-webview xstate @cypress/request @wry/context
@vitejs/plugin-basic-ssl mpath wordwrapjs @types/dompurify clipboardy union ansicolors stylelint-config-standard
postcss-gap-properties @types/argparse corser @types/bcryptjs node-preload @parcel/watcher-linux-arm64-glibc ajv-errors
expo-dev-menu-interface @esbuild/netbsd-arm64 promise-call-limit ts-invariant @types/sizzle acorn-jsx-walk satori
@astrojs/compiler-binding-linux-x64-gnu array-find-index @fastify/send inspect-with-kind @xhmikosr/decompress-tarbz2
@0no-co/graphql.web @adraffy/ens-normalize eslint-plugin-playwright @xterm/addon-fit @lexical/hashtag
@xhmikosr/decompress-targz @aws-sdk/client-cloudwatch postcss-color-rebeccapurple @tanstack/pacer-lite @hono/zod-validator
log4js react-window postcss-replace-overflow-wrap lefthook-linux-x64 parse-cache-control
@oxc-resolver/binding-linux-arm64-gnu expo-dev-menu mquery process-ancestry @colordx/core @types/web-push livekit-client
robots-parser optimism @babel/helper-builder-binary-assignment-operator-visitor react-number-format cssdb pause-stream
react-easy-router @datadog/browser-rum @slack/socket-mode @ionic/utils-process postcss-page-break @codemirror/lang-markdown
sql-formatter bcrypt postcss-image-set-function urijs @nx/js prom-client default-require-extensions @types/tmp
@opentelemetry/instrumentation-host-metrics @lexical/mark zone.js patch-package css-has-pseudo parse-css-color
@lexical/react @lexical/overflow @img/sharp-libvips-linuxmusl-arm64 @xhmikosr/decompress postcss-place
@aws-sdk/client-cloudfront css-blank-pseudo @trpc/server isomorphic-dompurify css-prefers-color-scheme grapheme-splitter
temporal-polyfill expo-dev-client @aws-sdk/client-sns eslint-plugin-simple-import-sort @ionic/utils-subprocess
@xhmikosr/decompress-unzip hex-rgb jsonschema postcss-font-variant @apidevtools/swagger-parser expo-system-ui
@asteasolutions/zod-to-openapi @next/swc-linux-arm64-gnu @angular/compiler es6-promisify @lexical/yjs map-stream
@csstools/postcss-progressive-custom-properties @googlemaps/js-api-loader lru_map @msgpack/msgpack @npmcli/query
qrcode-terminal @neondatabase/serverless onnxruntime-web rc-util table-layout expo-haptics @react-stately/utils
eslint-plugin-jsdoc @capacitor/core @shuding/opentype.js redeyed @ionic/utils-stream @algolia/requester-fetch
css-background-parser jest-serializer compare-version @nx/workspace @typescript-eslint/experimental-utils
@img/sharp-linuxmusl-arm64 @smithy/middleware-compression @scalar/openapi-upgrader prosemirror-collab eslint-plugin-es-x
@stylistic/eslint-plugin quill @oxfmt/binding-linux-x64-musl @angular/common @silvia-odwyer/photon-node esbuild-wasm
less-loader css-box-shadow @conventional-changelog/template unconfig-core mediabunny @angular/platform-browser
electron-builder-squirrel-windows @rollup/rollup-darwin-arm64 @upstash/redis @changesets/should-skip-package
@algolia/monitoring @types/canvas-confetti @semantic-release/error @apm-js-collab/code-transformer-bundler-plugins
promise-all-reject-late prosemirror-dropcursor @floating-ui/vue @commander-js/extra-typings random-bytes
@shikijs/transformers @fontsource/inter @react-native/asset-utils vinyl expo-eas-client uid-safe @types/mime-types
zen-observable-ts @supabase/node-fetch @lexical/devtools-core @phosphor-icons/react @napi-rs/keyring cardinal
vscode-json-languageservice postcss-values-parser @urql/core lodash.upperfirst react-email sdp-transform @capacitor/cli
tedious @clerk/backend @csstools/postcss-cascade-layers ordered-binary @edsdk/flmngr-ckeditor5 @stoplight/yaml
highlightjs-vue jscodeshift @types/history @sideway/address @esbuild/openharmony-arm64 @algolia/client-query-suggestions
@swc/core-linux-arm64-gnu radix3 hast-util-embedded lighthouse command-line-usage url-parse-lax expo-updates
@expo/vector-icons @rollup/rollup-win32-x64-msvc @algolia/client-abtesting @js-joda/core min-document
@oxc-transform/binding-linux-x64-gnu @lezer/xml @xmldom/is-dom-node @react-spring/core draco3d term-size global
tcp-port-used eslint-plugin-promise bootstrap foreach @modelcontextprotocol/node de-indent @lmdb/lmdb-linux-x64 vscode-nls
generic-names fetch-retry @react-spring/types event-stream @csstools/postcss-is-pseudo-class tunnel-rat
@radix-ui/react-icons @oven/bun-linux-x64 map-or-similar resolve-pathname @types/better-sqlite3 @angular/compiler-cli
lazy-cache @trysound/sax reserved-identifiers pony-cause js-sha256 csp_evaluator @codemirror/lang-sql @aws-sdk/client-ecs
@tiptap/markdown @sentry/cloudflare prosemirror-menu @tanstack/form-core webpack-hot-middleware
@csstools/postcss-oklab-function @types/pngjs @algolia/ingestion proggy @typescript/vfs notifications-node-client
hast-util-is-body-ok-link @apidevtools/openapi-schemas libsodium @egjs/hammerjs vite-plugin-pwa @gar/promisify pinia
@rolldown/binding-darwin-arm64 @azure/keyvault-keys @stoplight/yaml-ast-parser array.prototype.reduce which-command
weak-lru-cache @csstools/postcss-hwb-function protocols @react-spring/shared @remirror/core-constants unhead
@remix-run/route-pattern @aws-cdk/cloud-assembly-schema lighthouse-stack-packs @types/mocha @vercel/sandbox
@csstools/postcss-normalize-display-values @react-spring/animated hast-util-minify-whitespace postcss-opacity-percentage
prosemirror-trailing-node delay @expo-google-fonts/material-symbols @algolia/abtesting libsodium-wrappers @angular/forms
expo-structured-headers prism-react-renderer @apidevtools/swagger-methods @angular/cli expo-build-properties
@csstools/postcss-stepped-value-functions graphql-config memoizerific @types/oracledb @vue/test-utils @lezer/python
@mui/x-date-pickers react-leaflet expo-image @angular/router @aashutoshrathi/word-wrap @pnpm/linux-x64 electron-winstaller
@csstools/postcss-unset-value argue-cli @react-navigation/routers lightningcss-darwin-x64 @oxlint/binding-linux-arm64-gnu
aws-cdk parse5-sax-parser @react-spring/rafz babel-plugin-transform-typescript-metadata fnv1a-64 readable-web-to-node-stream
three-mesh-bvh evp_bytestokey app-root-path ansi-html aws-cdk-lib @hey-api/openapi-ts babel-plugin-const-enum executable
@cloudflare/workers-utils @codemirror/lang-xml hast-util-phrasing tsdown expo-symbols @csstools/postcss-font-format-keywords
http-link-header @types/turndown tinyps command-exists @types/wrap-ansi cypress valid-url @phenomnomnominal/tsquery
@stryker-mutator/util estree-util-value-to-estree parse5-html-rewriting-stream @rolldown/binding-win32-x64-msvc
@react-aria/ssr @types/passport @ctrl/tinycolor @storybook/components system-architecture @temporalio/common typeorm
@react-navigation/core expo-device react-resizable @img/sharp-darwin-arm64 @temporalio/proto tldts-icann
@algolia/client-insights @types/q
""".split()),
}
KNOWN = {
    "PyPI": frozenset("""
cchardet chardet fmpy mypy-boto3-drs pdbp phack pyaml pycose pymoo pyomo pyyaml
""".split()),
    "npm": frozenset("""
@prisma/adapter-ppg libpq mimer ttypescript
""".split()),
}
