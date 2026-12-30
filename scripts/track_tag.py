"""Headless, public-log-safe runner for GoogleFindMyTools.

By default, tracker names, canonic IDs, coordinates, semantic locations, and
Google Maps links are NEVER printed to stdout/stderr so this script is safe to
run in public GitHub Actions repositories.

Optional private delivery:
  - Set B2_KEY_ID, B2_APPLICATION_KEY, B2_BUCKET_ID, B2_BUCKET_NAME (and
    optionally B2_TAGWATCH_OBJECT_KEY, default 'tagwatch/latest.json') to save
    decrypted location reports privately to Backblaze B2.
  - Set FINDMY_PRINT_LOCATIONS=true ONLY when running locally on your own
    machine if you want coordinates printed to your terminal.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
import math
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
GFMT_DIR = REPO_ROOT / "GoogleFindMyTools"
SECRETS_PATH = GFMT_DIR / "Auth" / "secrets.json"
DEFAULT_B2_OBJECT_KEY = "tagwatch/latest.json"
DEFAULT_MAX_HISTORY = 500
DEFAULT_NTFY_SERVER = "https://ntfy.sh"
DEFAULT_NTFY_MIN_DISTANCE_METERS = 10.0
DEFAULT_B2_MAX_RETRIES = 3
DEFAULT_B2_BASE_TIMEOUT_SECONDS = 15.0
DEFAULT_B2_TIMEOUT_STEP_SECONDS = 10.0
DEFAULT_B2_BACKOFF_SECONDS = 2.0
RETRYABLE_HTTP_CODES = {408, 429, 500, 502, 503, 504}
PKT_TZ = dt.timezone(dt.timedelta(hours=5), name="PKT")


def _is_truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


def _exit_unconfigured(reason: str) -> None:
    print(f"[track_tag] {reason}")
    print(
        "[track_tag] Run GoogleFindMyTools locally once with Chrome to generate "
        "GoogleFindMyTools/Auth/secrets.json, then save its contents as the "
        "GitHub Actions secret FINDMY_SECRETS_JSON."
    )
    sys.exit(0 if _is_truthy(os.environ.get("FINDMY_SKIP_IF_UNCONFIGURED")) else 1)


def _validate_secrets() -> None:
    if not SECRETS_PATH.is_file():
        _exit_unconfigured("Auth/secrets.json is missing.")

    try:
        data = json.loads(SECRETS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _exit_unconfigured(f"Could not read Auth/secrets.json ({type(exc).__name__}).")

    if not isinstance(data, dict) or not data.get("aas_token"):
        _exit_unconfigured("Auth/secrets.json is missing 'aas_token'.")

    if not (data.get("owner_key") or data.get("shared_key")):
        _exit_unconfigured(
            "Auth/secrets.json is missing 'owner_key'/'shared_key'. "
            "Locate your tag once locally so encryption keys are cached."
        )


def _pick_device(canonic_ids: list[tuple[str, str]]) -> tuple[int, str, str]:
    target_id = os.environ.get("FINDMY_CANONIC_ID", "").strip()
    target_name = os.environ.get("FINDMY_DEVICE_NAME", "").strip().lower()

    if target_id:
        for idx, (name, cid) in enumerate(canonic_ids):
            if cid == target_id:
                return idx, name, cid
        raise RuntimeError("Configured tracker (FINDMY_CANONIC_ID) was not found.")

    if target_name:
        for idx, (name, cid) in enumerate(canonic_ids):
            if target_name in name.lower():
                return idx, name, cid
        raise RuntimeError("Configured tracker (FINDMY_DEVICE_NAME) was not found.")

    return 0, canonic_ids[0][0], canonic_ids[0][1]


def _extract_locations(result_proto: Any) -> list[dict[str, Any]]:
    from FMDNCrypto.foreign_tracker_cryptor import decrypt
    from KeyBackup.cloud_key_decryptor import decrypt_aes_gcm
    from NovaApi.ExecuteAction.LocateTracker.decrypt_locations import (
        is_mcu_tracker,
        retrieve_identity_key,
    )
    from ProtoDecoders import Common_pb2, DeviceUpdate_pb2

    device_registration = result_proto.deviceMetadata.information.deviceRegistration
    identity_key = retrieve_identity_key(device_registration)
    locations_proto = (
        result_proto.deviceMetadata.information.locationInformation.reports.recentLocationAndNetworkLocations
    )
    is_mcu = is_mcu_tracker(device_registration)

    network_locations = list(locations_proto.networkLocations)
    network_locations_time = list(locations_proto.networkLocationTimestamps)

    if locations_proto.HasField("recentLocation"):
        network_locations.append(locations_proto.recentLocation)
        network_locations_time.append(locations_proto.recentLocationTimestamp)

    reports: list[dict[str, Any]] = []
    for loc, ts in zip(network_locations, network_locations_time):
        unix_ts = int(ts.seconds)
        iso_ts = dt.datetime.fromtimestamp(unix_ts, tz=dt.timezone.utc).isoformat()

        if loc.status == Common_pb2.Status.SEMANTIC:
            reports.append(
                {
                    "type": "semantic",
                    "timestamp": unix_ts,
                    "observedAt": iso_ts,
                    "semanticLocation": loc.semanticLocation.locationName,
                    "status": int(loc.status),
                    "isOwnReport": True,
                }
            )
            continue

        encrypted_location = loc.geoLocation.encryptedReport.encryptedLocation
        public_key_random = loc.geoLocation.encryptedReport.publicKeyRandom

        if public_key_random == b"":
            identity_key_hash = hashlib.sha256(identity_key).digest()
            decrypted_bytes = decrypt_aes_gcm(identity_key_hash, encrypted_location)
        else:
            time_offset = 0 if is_mcu else loc.geoLocation.deviceTimeOffset
            decrypted_bytes = decrypt(
                identity_key, encrypted_location, public_key_random, time_offset
            )

        proto_loc = DeviceUpdate_pb2.Location()
        proto_loc.ParseFromString(decrypted_bytes)
        latitude = proto_loc.latitude / 1e7
        longitude = proto_loc.longitude / 1e7

        reports.append(
            {
                "type": "geo",
                "timestamp": unix_ts,
                "observedAt": iso_ts,
                "latitude": latitude,
                "longitude": longitude,
                "altitude": proto_loc.altitude,
                "accuracy": float(loc.geoLocation.accuracy),
                "status": int(loc.status),
                "isOwnReport": bool(loc.geoLocation.encryptedReport.isOwnReport),
                "googleMapsUrl": f"https://www.google.com/maps/search/?api=1&query={latitude},{longitude}",
            }
        )

    reports.sort(key=lambda r: r.get("timestamp", 0), reverse=True)
    return reports


def _get_b2_config() -> dict[str, str] | None:
    key_id = os.environ.get("B2_KEY_ID", "").strip()
    app_key = os.environ.get("B2_APPLICATION_KEY", "").strip()
    bucket_id = os.environ.get("B2_BUCKET_ID", "").strip()
    bucket_name = os.environ.get("B2_BUCKET_NAME", "").strip()
    object_key = (
        os.environ.get("B2_TAGWATCH_OBJECT_KEY", DEFAULT_B2_OBJECT_KEY)
        .strip()
        .lstrip("/")
        or DEFAULT_B2_OBJECT_KEY
    )
    if not (key_id and app_key and bucket_id and bucket_name):
        return None
    return {
        "key_id": key_id,
        "app_key": app_key,
        "bucket_id": bucket_id,
        "bucket_name": bucket_name,
        "object_key": object_key,
    }


def _assert_b2_url(raw_url: str) -> str:
    parsed = urllib.parse.urlparse(raw_url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not host.endswith(
        (".backblazeb2.com", ".backblaze.com")
    ):
        raise RuntimeError("Unexpected Backblaze B2 endpoint URL.")
    return raw_url


def _encode_b2_path(object_key: str) -> str:
    return "/".join(urllib.parse.quote(seg, safe="") for seg in object_key.split("/"))


def _report_dedupe_key(entry: dict[str, Any]) -> tuple[Any, ...]:
    if entry.get("type") == "semantic":
        return ("semantic", entry.get("timestamp"), entry.get("semanticLocation"))
    return (
        "geo",
        entry.get("timestamp"),
        round(float(entry.get("latitude", 0.0)), 6),
        round(float(entry.get("longitude", 0.0)), 6),
    )


def _haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    earth_radius_m = 6371000.0
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    d_phi = math.radians(lat2 - lat1)
    d_lambda = math.radians(lon2 - lon1)
    a = (
        math.sin(d_phi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(d_lambda / 2.0) ** 2
    )
    c = 2.0 * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))
    return earth_radius_m * c


def _newest_geo(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    geos = [
        e
        for e in entries
        if isinstance(e, dict)
        and e.get("type") == "geo"
        and isinstance(e.get("latitude"), (int, float))
        and isinstance(e.get("longitude"), (int, float))
    ]
    if not geos:
        return None
    geos.sort(key=lambda r: int(r.get("timestamp", 0) or 0), reverse=True)
    return geos[0]


def _get_ntfy_config() -> dict[str, Any] | None:
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    if not topic or topic == "REPLACE_ME":
        return None
    server = (
        os.environ.get("NTFY_SERVER", DEFAULT_NTFY_SERVER).strip().rstrip("/")
        or DEFAULT_NTFY_SERVER
    )
    parsed = urllib.parse.urlparse(server)
    if parsed.scheme != "https" or not parsed.hostname:
        raise RuntimeError("NTFY_SERVER must be a valid https:// URL.")
    try:
        min_distance = float(
            os.environ.get(
                "NTFY_MIN_DISTANCE_METERS", str(DEFAULT_NTFY_MIN_DISTANCE_METERS)
            )
            or DEFAULT_NTFY_MIN_DISTANCE_METERS
        )
    except ValueError:
        min_distance = DEFAULT_NTFY_MIN_DISTANCE_METERS
    return {
        "server": server,
        "topic": topic,
        "min_distance_m": max(0.0, min_distance),
    }


def _format_pkt_time(report: dict[str, Any]) -> str:
    raw_ts = report.get("timestamp")
    parsed_dt: dt.datetime | None = None
    if isinstance(raw_ts, (int, float)) and raw_ts > 0:
        parsed_dt = dt.datetime.fromtimestamp(float(raw_ts), tz=dt.timezone.utc)
    else:
        observed = report.get("observedAt")
        if isinstance(observed, str) and observed.strip():
            try:
                parsed_dt = dt.datetime.fromisoformat(
                    observed.strip().replace("Z", "+00:00")
                )
                if parsed_dt.tzinfo is None:
                    parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
            except ValueError:
                return observed.strip()
    if parsed_dt is None:
        return ""
    return parsed_dt.astimezone(PKT_TZ).strftime("%d %b %Y, %I:%M:%S %p PKT")


def _send_ntfy_alert(
    device_name: str,
    report: dict[str, Any],
    distance_m: float | None,
    ntfy_cfg: dict[str, Any],
) -> None:
    lat = float(report["latitude"])
    lon = float(report["longitude"])
    maps_url = (
        report.get("googleMapsUrl")
        or f"https://www.google.com/maps/search/?api=1&query={lat},{lon}"
    )
    observed_pkt = _format_pkt_time(report)
    accuracy = report.get("accuracy")

    if distance_m is None:
        title = "TagWatch: Initial Location"
        headline = f"{device_name} — initial tracked location"
    else:
        moved_label = (
            f"{distance_m / 1000.0:.2f} km"
            if distance_m >= 1000.0
            else f"{distance_m:.0f} m"
        )
        title = f"TagWatch: Moved {moved_label}"
        headline = f"{device_name} moved {moved_label} from its previous spot."

    lines = [
        headline,
        f"Coordinates: {lat:.6f}, {lon:.6f}",
    ]
    if isinstance(accuracy, (int, float)) and accuracy > 0:
        lines.append(f"Accuracy: +/- {accuracy:.0f} m")
    if observed_pkt:
        lines.append(f"Observed: {observed_pkt}")
    lines.append(f"Map: {maps_url}")

    endpoint = f"{ntfy_cfg['server']}/{urllib.parse.quote(ntfy_cfg['topic'], safe='')}"
    req = urllib.request.Request(
        endpoint,
        method="POST",
        data="\n".join(lines).encode("utf-8"),
        headers={
            "Title": title,
            "Priority": "default",
            "Tags": "car,round_pushpin",
            "Click": maps_url,
            "Content-Type": "text/plain; charset=utf-8",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            if resp.status not in (200, 201, 204):
                raise RuntimeError(f"ntfy notification failed (HTTP {resp.status}).")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"ntfy notification failed (HTTP {exc.code}).") from None


def _get_b2_retry_settings() -> dict[str, float | int]:
    try:
        max_retries = int(
            os.environ.get("B2_MAX_RETRIES", str(DEFAULT_B2_MAX_RETRIES))
            or DEFAULT_B2_MAX_RETRIES
        )
    except ValueError:
        max_retries = DEFAULT_B2_MAX_RETRIES
    try:
        base_timeout = float(
            os.environ.get(
                "B2_BASE_TIMEOUT_SECONDS", str(DEFAULT_B2_BASE_TIMEOUT_SECONDS)
            )
            or DEFAULT_B2_BASE_TIMEOUT_SECONDS
        )
    except ValueError:
        base_timeout = DEFAULT_B2_BASE_TIMEOUT_SECONDS
    try:
        timeout_step = float(
            os.environ.get(
                "B2_TIMEOUT_STEP_SECONDS", str(DEFAULT_B2_TIMEOUT_STEP_SECONDS)
            )
            or DEFAULT_B2_TIMEOUT_STEP_SECONDS
        )
    except ValueError:
        timeout_step = DEFAULT_B2_TIMEOUT_STEP_SECONDS
    try:
        backoff_base = float(
            os.environ.get("B2_BACKOFF_SECONDS", str(DEFAULT_B2_BACKOFF_SECONDS))
            or DEFAULT_B2_BACKOFF_SECONDS
        )
    except ValueError:
        backoff_base = DEFAULT_B2_BACKOFF_SECONDS
    return {
        "max_retries": max(0, max_retries),
        "base_timeout": max(5.0, base_timeout),
        "timeout_step": max(0.0, timeout_step),
        "backoff_base": max(0.0, backoff_base),
    }


def _b2_request_with_retry(
    operation: str,
    make_request: Any,
    settings: dict[str, float | int],
    *,
    allow_404: bool = False,
) -> tuple[int, bytes]:
    max_retries = int(settings["max_retries"])
    base_timeout = float(settings["base_timeout"])
    timeout_step = float(settings["timeout_step"])
    backoff_base = float(settings["backoff_base"])

    for attempt in range(max_retries + 1):
        timeout_s = base_timeout + (attempt * timeout_step)
        try:
            req = make_request()
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                status = int(resp.status)
                body = resp.read()
                if status in RETRYABLE_HTTP_CODES:
                    raise urllib.error.HTTPError(
                        req.full_url, status, "Retryable HTTP status", resp.headers, None
                    )
                return status, body
        except urllib.error.HTTPError as exc:
            if allow_404 and exc.code == 404:
                return 404, b""
            retryable = exc.code in RETRYABLE_HTTP_CODES
            if not retryable or attempt >= max_retries:
                raise RuntimeError(
                    f"Backblaze B2 {operation} failed (HTTP {exc.code})."
                ) from None
            delay_s = backoff_base * (2**attempt)
            next_timeout_s = base_timeout + ((attempt + 1) * timeout_step)
            print(
                f"[track_tag] Backblaze B2 {operation} returned HTTP {exc.code}; "
                f"retry {attempt + 1}/{max_retries} in {delay_s:.1f}s "
                f"(next timeout {next_timeout_s:.0f}s)..."
            )
            if delay_s > 0:
                time.sleep(delay_s)
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            if attempt >= max_retries:
                reason = (
                    "timed out"
                    if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower()
                    else type(exc).__name__
                )
                raise RuntimeError(
                    f"Backblaze B2 {operation} failed after {max_retries + 1} attempts ({reason})."
                ) from None
            delay_s = backoff_base * (2**attempt)
            next_timeout_s = base_timeout + ((attempt + 1) * timeout_step)
            reason = (
                "timed out"
                if isinstance(exc, TimeoutError) or "timed out" in str(exc).lower()
                else type(exc).__name__
            )
            print(
                f"[track_tag] Backblaze B2 {operation} {reason}; "
                f"retry {attempt + 1}/{max_retries} in {delay_s:.1f}s "
                f"(next timeout {next_timeout_s:.0f}s)..."
            )
            if delay_s > 0:
                time.sleep(delay_s)

    raise RuntimeError(f"Backblaze B2 {operation} failed after retries.")


def _save_to_b2(
    device_name: str, reports: list[dict[str, Any]], config: dict[str, str]
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    retry_settings = _get_b2_retry_settings()
    creds = base64.b64encode(f"{config['key_id']}:{config['app_key']}".encode("utf-8")).decode(
        "ascii"
    )
    _, auth_body = _b2_request_with_retry(
        "auth",
        lambda: urllib.request.Request(
            "https://api.backblazeb2.com/b2api/v3/b2_authorize_account",
            method="GET",
            headers={"Authorization": f"Basic {creds}"},
        ),
        retry_settings,
    )
    auth_data = json.loads(auth_body.decode("utf-8"))

    auth_token = auth_data["authorizationToken"]
    storage_api = auth_data.get("apiInfo", {}).get("storageApi", {})
    api_url = _assert_b2_url(storage_api.get("apiUrl") or auth_data.get("apiUrl", ""))
    download_url = _assert_b2_url(
        storage_api.get("downloadUrl") or auth_data.get("downloadUrl", "")
    )

    encoded_key = _encode_b2_path(config["object_key"])
    file_url = (
        f"{download_url}/file/{urllib.parse.quote(config['bucket_name'], safe='')}/{encoded_key}"
    )

    existing_history: list[dict[str, Any]] = []
    dl_status, dl_body = _b2_request_with_retry(
        "download",
        lambda: urllib.request.Request(
            file_url, method="GET", headers={"Authorization": auth_token}
        ),
        retry_settings,
        allow_404=True,
    )
    if dl_status != 404 and dl_body:
        try:
            existing_payload = json.loads(dl_body.decode("utf-8"))
            if isinstance(existing_payload, dict) and isinstance(
                existing_payload.get("history"), list
            ):
                existing_history = [
                    item for item in existing_payload["history"] if isinstance(item, dict)
                ]
        except (json.JSONDecodeError, ValueError):
            existing_history = []

    prev_geo = _newest_geo(existing_history)

    now_iso = dt.datetime.now(tz=dt.timezone.utc).isoformat()
    seen: set[tuple[Any, ...]] = set()
    merged_history: list[dict[str, Any]] = []
    for entry in reports + existing_history:
        key = _report_dedupe_key(entry)
        if key in seen:
            continue
        seen.add(key)
        merged_history.append(entry)

    merged_history.sort(key=lambda r: int(r.get("timestamp", 0) or 0), reverse=True)
    max_history = int(os.environ.get("FINDMY_MAX_HISTORY", str(DEFAULT_MAX_HISTORY)))
    merged_history = merged_history[: max(1, max_history)]

    payload = {
        "version": 1,
        "updatedAt": now_iso,
        "deviceName": device_name,
        "latest": merged_history[0] if merged_history else None,
        "history": merged_history,
    }
    body_bytes = json.dumps(payload, indent=2).encode("utf-8")
    sha1_hex = hashlib.sha1(body_bytes).hexdigest()

    max_retries = int(retry_settings["max_retries"])
    base_timeout = float(retry_settings["base_timeout"])
    timeout_step = float(retry_settings["timeout_step"])
    backoff_base = float(retry_settings["backoff_base"])

    uploaded = False
    for attempt in range(max_retries + 1):
        attempt_settings = {
            "max_retries": 0,
            "base_timeout": base_timeout + (attempt * timeout_step),
            "timeout_step": 0.0,
            "backoff_base": 0.0,
        }
        try:
            _, upload_url_body = _b2_request_with_retry(
                "get upload URL",
                lambda: urllib.request.Request(
                    f"{api_url}/b2api/v3/b2_get_upload_url",
                    method="POST",
                    data=json.dumps({"bucketId": config["bucket_id"]}).encode("utf-8"),
                    headers={
                        "Authorization": auth_token,
                        "Content-Type": "application/json",
                    },
                ),
                attempt_settings,
            )
            upload_meta = json.loads(upload_url_body.decode("utf-8"))
            upload_url = _assert_b2_url(upload_meta["uploadUrl"])

            up_status, _ = _b2_request_with_retry(
                "upload",
                lambda: urllib.request.Request(
                    upload_url,
                    method="POST",
                    data=body_bytes,
                    headers={
                        "Authorization": upload_meta["authorizationToken"],
                        "X-Bz-File-Name": encoded_key,
                        "Content-Type": "application/json; charset=utf-8",
                        "Content-Length": str(len(body_bytes)),
                        "X-Bz-Content-Sha1": sha1_hex,
                    },
                ),
                attempt_settings,
            )
            if up_status not in (200, 201):
                raise RuntimeError(f"Backblaze B2 upload failed (HTTP {up_status}).")
            uploaded = True
            break
        except RuntimeError as exc:
            if attempt >= max_retries:
                raise
            delay_s = backoff_base * (2**attempt)
            next_timeout_s = base_timeout + ((attempt + 1) * timeout_step)
            print(
                f"[track_tag] {exc} Fetching fresh upload URL — "
                f"retry {attempt + 1}/{max_retries} in {delay_s:.1f}s "
                f"(next timeout {next_timeout_s:.0f}s)..."
            )
            if delay_s > 0:
                time.sleep(delay_s)

    if not uploaded:
        raise RuntimeError("Backblaze B2 upload failed after retries.")

    latest_geo = _newest_geo(reports)
    return prev_geo, latest_geo


def _print_local_reports(device_name: str, reports: list[dict[str, Any]]) -> None:
    print(f"[track_tag] Tracker: {device_name}")
    print("-" * 40)
    for rep in reports:
        if rep.get("type") == "semantic":
            print(f"Semantic Location: {rep.get('semanticLocation')}")
        else:
            print(f"Latitude: {rep.get('latitude')}")
            print(f"Longitude: {rep.get('longitude')}")
            print(f"Altitude: {rep.get('altitude')}")
            print(f"Google Maps Link: {rep.get('googleMapsUrl')}")
        print(f"Observed At (UTC): {rep.get('observedAt')}")
        print(f"Status: {rep.get('status')}")
        print(f"Is Own Report: {rep.get('isOwnReport')}")
        print("-" * 40)


def main() -> None:
    _validate_secrets()
    print_locations = _is_truthy(os.environ.get("FINDMY_PRINT_LOCATIONS"))

    sys.path.insert(0, str(GFMT_DIR))

    from Auth.fcm_receiver import FcmReceiver
    from NovaApi.ExecuteAction.LocateTracker.location_request import create_location_request
    from NovaApi.ListDevices.nbe_list_devices import request_device_list
    from NovaApi.nova_request import nova_request
    from NovaApi.scopes import NOVA_ACTION_API_SCOPE
    from NovaApi.util import generate_random_uuid
    from ProtoDecoders.decoder import (
        get_canonic_ids,
        parse_device_list_protobuf,
        parse_device_update_protobuf,
    )

    print("[track_tag] Fetching registered Find My Device trackers...")
    result_hex = request_device_list()
    device_list = parse_device_list_protobuf(result_hex)
    canonic_ids = get_canonic_ids(device_list)

    if not canonic_ids:
        print("[track_tag] No trackers found on this account.")
        return

    print(f"[track_tag] Found {len(canonic_ids)} tracker(s).")

    selected_idx, device_name, canonic_id = _pick_device(canonic_ids)
    timeout_s = max(15, int(os.environ.get("FINDMY_TIMEOUT_SECONDS", "60") or "60"))
    max_attempts = max(1, int(os.environ.get("FINDMY_MAX_ATTEMPTS", "2") or "2"))
    fcm_ready_timeout_s = max(
        5, int(os.environ.get("FINDMY_FCM_READY_TIMEOUT_SECONDS", "15") or "15")
    )

    result_proto = None
    pending_uuids: set[str] = set()
    unmatched_responses = 0

    def handle_location_response(response: str) -> None:
        nonlocal result_proto, unmatched_responses
        try:
            device_update = parse_device_update_protobuf(response)
        except Exception as exc:
            print(
                f"[track_tag] Ignored malformed FCM response ({type(exc).__name__})."
            )
            return
        resp_uuid = device_update.fcmMetadata.requestUuid
        if resp_uuid in pending_uuids:
            if result_proto is None:
                print("[track_tag] Location response received. Decrypting...")
                result_proto = device_update
        else:
            unmatched_responses += 1

    receiver = FcmReceiver()
    fcm_token = receiver.register_for_location_updates(handle_location_response)

    ready_deadline = time.monotonic() + fcm_ready_timeout_s
    while time.monotonic() < ready_deadline and not receiver.pc.is_started():
        time.sleep(0.2)
    if receiver.pc.is_started():
        print("[track_tag] FCM listener connected and ready.")
    else:
        print(
            f"[track_tag] FCM listener did not report ready within {fcm_ready_timeout_s}s; proceeding anyway."
        )

    for attempt in range(1, max_attempts + 1):
        request_uuid = generate_random_uuid()
        pending_uuids.add(request_uuid)
        print(
            f"[track_tag] Requesting location for tracker #{selected_idx + 1} "
            f"(attempt {attempt}/{max_attempts}, timeout {timeout_s}s)..."
        )
        hex_payload = create_location_request(canonic_id, fcm_token, request_uuid)
        nova_request(NOVA_ACTION_API_SCOPE, hex_payload)

        deadline = time.monotonic() + timeout_s
        while result_proto is None and time.monotonic() < deadline:
            time.sleep(0.2)

        if result_proto is not None:
            break

        if attempt < max_attempts:
            print(
                f"[track_tag] No location report after {timeout_s}s "
                f"(unmatched FCM packets: {unmatched_responses}); retrying..."
            )
            time.sleep(2)

    if result_proto is None:
        state_note = "connected" if receiver.pc.is_started() else "not connected"
        raise TimeoutError(
            f"Timed out after {max_attempts} attempt(s) of {timeout_s}s waiting for a location report "
            f"(FCM listener {state_note}, unmatched packets: {unmatched_responses})."
        )

    reports = _extract_locations(result_proto)
    if not reports:
        print("[track_tag] No location reports returned.")
        return

    print(f"[track_tag] Decrypted {len(reports)} location report(s).")

    b2_config = _get_b2_config()
    if b2_config:
        prev_geo, latest_geo = _save_to_b2(device_name, reports, b2_config)
        print("[track_tag] Saved latest location privately to Backblaze B2.")

        ntfy_cfg = _get_ntfy_config()
        if ntfy_cfg and latest_geo:
            threshold_m = ntfy_cfg["min_distance_m"]
            if prev_geo is None:
                _send_ntfy_alert(device_name, latest_geo, None, ntfy_cfg)
                print("[track_tag] Initial location alert sent via ntfy.")
            elif int(latest_geo.get("timestamp", 0) or 0) < int(
                prev_geo.get("timestamp", 0) or 0
            ):
                print(
                    "[track_tag] Received older report than previous; ntfy notification skipped."
                )
            else:
                distance_m = _haversine_meters(
                    float(prev_geo["latitude"]),
                    float(prev_geo["longitude"]),
                    float(latest_geo["latitude"]),
                    float(latest_geo["longitude"]),
                )
                if distance_m > threshold_m:
                    _send_ntfy_alert(device_name, latest_geo, distance_m, ntfy_cfg)
                    print(
                        f"[track_tag] Movement alert sent via ntfy (exceeded {threshold_m:.0f}m threshold)."
                    )
                else:
                    print(
                        f"[track_tag] Movement within {threshold_m:.0f}m threshold; ntfy notification skipped."
                    )

    if print_locations:
        _print_local_reports(device_name, reports)
    elif not b2_config:
        print(
            "[track_tag] Log output suppressed for public-repo safety. "
            "Add B2_KEY_ID, B2_APPLICATION_KEY, B2_BUCKET_ID, and B2_BUCKET_NAME "
            "secrets to store locations privately in Backblaze B2."
        )


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as exc:
        if _is_truthy(os.environ.get("FINDMY_PRINT_LOCATIONS")) or isinstance(
            exc, (RuntimeError, TimeoutError)
        ):
            print(f"[track_tag] Error ({type(exc).__name__}): {exc}")
        else:
            print(
                f"[track_tag] Error ({type(exc).__name__}). "
                "Details suppressed for public-repo safety."
            )
        sys.exit(1)
