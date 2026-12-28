"""Constants for Access Guard."""

from datetime import timedelta

DOMAIN = "access_guard"

SCAN_INTERVAL = timedelta(seconds=30)
# An open app or browser renews its 30-minute access token; used within this is "connected now".
ACTIVE_WINDOW = timedelta(minutes=35)
HISTORY_LEN = 25        # the last actions, and the last alerts

EVENT_NEW_LOGIN = f"{DOMAIN}_new_login"
EVENT_LOGIN_REMOVED = f"{DOMAIN}_login_removed"

CONF_GEO_PATH = "geo_path"
CONF_HOME_WAN_ENTITY = "home_wan_entity"
DEFAULT_GEO_FILE = "dbip-country-lite.csv.gz"

SERVICE_SIGN_OUT = "sign_out"
SERVICE_SIGN_OUT_USER = "sign_out_user"
SERVICE_UNBAN = "unban"
SERVICE_GET_DETAILS = "get_details"

EVENT_ANOMALY = f"{DOMAIN}_anomaly"
EVENT_UNBANNED = f"{DOMAIN}_unbanned"

CONF_RULES = "rules"              # 0.2.0: the rules on; read only to derive CONF_RULES_OFF
CONF_RULES_OFF = "rules_off"
CONF_BURST_FAILURES = "burst_failures"
CONF_ALLOWED_COUNTRIES = "allowed_countries"
CONF_ACTIONABLE = "actionable"
CONF_FAILURES_BEFORE_LOGIN = "failures_before_login"
CONF_SENSITIVE_DOMAINS = "sensitive_domains"
CONF_PERSISTENT_NOTIFICATION = "persistent_notification"
CONF_NOTIFY_SERVICE = "notify_service"

# Actions a browser or app runs by itself under its user, not something the person did; and reading
# this log, which would push what it holds out of it.
NOT_A_PERSON = {("system_log", "write"), (DOMAIN, SERVICE_GET_DETAILS)}
