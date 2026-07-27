import os


BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))
)

DATA_DIR = os.path.join(BASE_DIR, "data")
MODEL_DIR = os.path.join(BASE_DIR, "models")
LOG_DIR = os.path.join(BASE_DIR, "logs")

MODEL_PATH = os.getenv(
    "MODEL_PATH",
    os.path.join(MODEL_DIR, "threat_detector_rf.pkl")
)

DB_PATH = os.getenv(
    "THREATSHARK_DB",
    os.path.join(DATA_DIR, "threatshark_soc.db")
)

ROWS_PER_FILE = int(
    os.getenv("ROWS_PER_FILE", "200000")
)

FLOW_TIMEOUT = int(
    os.getenv("FLOW_TIMEOUT", "30")
)

ALERT_COOLDOWN_SECONDS = int(
    os.getenv("ALERT_COOLDOWN_SECONDS", "60")
)

RULE_ENGINE_ENABLED = os.getenv("RULE_ENGINE_ENABLED", "true").lower() == "true"
MONITOR_LOCAL_HOST = os.getenv("MONITOR_LOCAL_HOST", "false").lower() == "true"
BEHAVIOR_WINDOW_SECONDS = int(os.getenv("BEHAVIOR_WINDOW_SECONDS", "60"))
MIN_ML_ALERT_CONFIDENCE = float(os.getenv("MIN_ML_ALERT_CONFIDENCE", "0.85"))
SUPPRESS_INFRASTRUCTURE_ALERTS = (
    os.getenv("SUPPRESS_INFRASTRUCTURE_ALERTS", "true").lower() == "true"
)

AUTO_BLOCK_ENABLED = os.getenv("AUTO_BLOCK_ENABLED", "true").lower() == "true"
AUTO_BLOCK_SEVERITIES = {
    item.strip().upper()
    for item in os.getenv("AUTO_BLOCK_SEVERITIES", "CRITICAL,HIGH").split(",")
    if item.strip()
}

APP_HOST = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT = int(os.getenv("APP_PORT", "5000"))
APP_DEBUG = os.getenv("APP_DEBUG", "true").lower() == "true"

AUTH_ENABLED = os.getenv("AUTH_ENABLED", "false").lower() == "true"
API_TOKEN = os.getenv("API_TOKEN", "change-me")
SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-change-me")
DEFAULT_ADMIN_USERNAME = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123")
DEMO_MODE_ENABLED = os.getenv("DEMO_MODE_ENABLED", "false").lower() == "true"
SCAPY_INTERFACE = os.getenv("SCAPY_INTERFACE", "")

DATABASE_URL = os.getenv("DATABASE_URL", "")
GEOIP_DB_PATH = os.getenv("GEOIP_DB_PATH", "")
GEOIP_ASN_DB_PATH = os.getenv("GEOIP_ASN_DB_PATH", "")
GEOIP_FALLBACK_LATITUDE = float(os.getenv("GEOIP_FALLBACK_LATITUDE", "20.5937"))
GEOIP_FALLBACK_LONGITUDE = float(os.getenv("GEOIP_FALLBACK_LONGITUDE", "78.9629"))
GEOIP_FALLBACK_LABEL = os.getenv("GEOIP_FALLBACK_LABEL", "Private Lab Network")
SENSOR_SHARED_TOKEN = os.getenv("SENSOR_SHARED_TOKEN", "sensor-change-me")
TRUST_LOCAL_SENSOR = os.getenv("TRUST_LOCAL_SENSOR", "true").lower() == "true"

os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(MODEL_DIR, exist_ok=True)
os.makedirs(LOG_DIR, exist_ok=True)
