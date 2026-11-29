from __future__ import annotations

import argparse
import json
import logging
import sys
import winreg
from dataclasses import dataclass
from pathlib import Path
from typing import Any

LOCKDOWN_STATE_FILE = r"C:\ProgramData\SPIG\lockdown_state.json"

logger = logging.getLogger("spig.lockdown")

_NOT_PRESENT = "NOT_PRESENT"
_KEY_WRITE_ACCESS = winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE


@dataclass
class RegistrySetting:
    name: str
    hive: int
    key_path: str
    value_name: str
    desired_value: Any
    value_type: int
    requires_admin: bool = False


LOCKDOWN_SETTINGS: list[RegistrySetting] = [
    # Disabling Explorer thumbnails prevents zero-click image decoding when a folder is opened.
    RegistrySetting(
        name="DisableThumbnails_HKCU",
        hive=winreg.HKEY_CURRENT_USER,
        key_path=r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name="DisableThumbnails",
        desired_value=1,
        value_type=winreg.REG_DWORD,
    ),
    # Policy-enforced thumbnail disable blocks Explorer from silently invoking WIC decoders system-wide.
    RegistrySetting(
        name="DisableThumbnails_HKLM_Policy",
        hive=winreg.HKEY_LOCAL_MACHINE,
        key_path=r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
        value_name="DisableThumbnails",
        desired_value=1,
        value_type=winreg.REG_DWORD,
        requires_admin=True,
    ),
    # Disabling thumbnail cache avoids stale decoded image artifacts from being read back later.
    RegistrySetting(
        name="NoThumbnailCache",
        hive=winreg.HKEY_CURRENT_USER,
        key_path=r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name="NoThumbnailCache",
        desired_value=1,
        value_type=winreg.REG_DWORD,
    ),
    # Disabling the preview pane blocks IPreviewHandler-based zero-click image rendering in Explorer.
    RegistrySetting(
        name="DisablePreviewPane_Policy",
        hive=winreg.HKEY_CURRENT_USER,
        key_path=r"Software\Policies\Microsoft\Windows\Explorer",
        value_name="DisablePreviewPane",
        desired_value=1,
        value_type=winreg.REG_DWORD,
    ),
    # Hiding preview handlers stops Explorer UI features from activating image preview decoders.
    RegistrySetting(
        name="ShowPreviewHandlers",
        hive=winreg.HKEY_CURRENT_USER,
        key_path=r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name="ShowPreviewHandlers",
        desired_value=0,
        value_type=winreg.REG_DWORD,
    ),
    # Forcing icon-only view prevents Explorer from decoding file contents into rendered thumbnails.
    RegistrySetting(
        name="IconsOnly",
        hive=winreg.HKEY_CURRENT_USER,
        key_path=r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name="IconsOnly",
        desired_value=1,
        value_type=winreg.REG_DWORD,
    ),
    # Restricting Windows Search reduces background image decoding during indexing and metadata extraction.
    # Showing real file extensions helps users spot disguised executable payloads before execution.
    RegistrySetting(
        name="HideFileExt",
        hive=winreg.HKEY_CURRENT_USER,
        key_path=r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        value_name="HideFileExt",
        desired_value=0,
        value_type=winreg.REG_DWORD,
    ),
]


def _hive_name(hive: int) -> str:
    if hive == winreg.HKEY_CURRENT_USER:
        return "HKCU"
    if hive == winreg.HKEY_LOCAL_MACHINE:
        return "HKLM"
    return f"HIVE({hive})"


def _setting_ref(setting: RegistrySetting) -> str:
    return f"{_hive_name(setting.hive)}\\{setting.key_path}\\{setting.value_name}"


def _load_state() -> dict[str, Any]:
    state_path = Path(LOCKDOWN_STATE_FILE)
    if not state_path.exists():
        return {}

    try:
        loaded = json.loads(state_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning("Failed to load lockdown state from %s: %s", state_path, exc)
        return {}

    if not isinstance(loaded, dict):
        logger.warning("Lockdown state file %s did not contain a JSON object", state_path)
        return {}

    return loaded


def _save_state(state: dict[str, Any]) -> None:
    state_path = Path(LOCKDOWN_STATE_FILE)
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state, indent=2), encoding="utf-8")
    except Exception as exc:
        logger.error("Failed to save lockdown state to %s: %s", state_path, exc)


def _open_key_for_write(setting: RegistrySetting) -> Any:
    return winreg.CreateKeyEx(setting.hive, setting.key_path, 0, _KEY_WRITE_ACCESS)


def _open_key_for_read(setting: RegistrySetting) -> Any:
    return winreg.OpenKey(setting.hive, setting.key_path, 0, winreg.KEY_READ)


def _capture_original_value(state: dict[str, Any], setting: RegistrySetting, key: Any) -> None:
    if setting.name in state:
        logger.debug("Original value for %s already captured; preserving existing rollback data", setting.name)
        return

    try:
        original_value, original_type = winreg.QueryValueEx(key, setting.value_name)
        state[setting.name] = {"value": original_value, "type": original_type}
        logger.info("Captured original value for %s (%s)", setting.name, _setting_ref(setting))
    except FileNotFoundError:
        state[setting.name] = {"value": _NOT_PRESENT}
        logger.info("Captured absent original value for %s (%s)", setting.name, _setting_ref(setting))
    except Exception as exc:
        logger.error("Failed to capture original value for %s: %s", setting.name, exc)
        raise


def _enumerate_wic_codecs() -> None:
    codec_root_path = r"SOFTWARE\Microsoft\Windows Imaging Component\WIC\Codecs"
    codec_root = None
    try:
        codec_root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, codec_root_path, 0, winreg.KEY_READ)
        index = 0
        while True:
            try:
                subkey_name = winreg.EnumKey(codec_root, index)
            except OSError:
                break

            subkey = None
            try:
                subkey = winreg.OpenKey(codec_root, subkey_name, 0, winreg.KEY_READ)
                clsid, _ = winreg.QueryValueEx(subkey, "CLSID")
                logger.info(
                    "WIC codec registration detected: %s\\%s CLSID=%s",
                    codec_root_path,
                    subkey_name,
                    clsid,
                )
            except FileNotFoundError:
                logger.info(
                    "WIC codec registration detected without CLSID value: %s\\%s",
                    codec_root_path,
                    subkey_name,
                )
            except Exception as exc:
                logger.warning("Failed to inspect WIC codec registration %s\\%s: %s", codec_root_path, subkey_name, exc)
            finally:
                if subkey is not None:
                    try:
                        winreg.CloseKey(subkey)
                    except Exception as exc:
                        logger.debug("Failed to close WIC codec subkey %s\\%s: %s", codec_root_path, subkey_name, exc)

            index += 1
    except FileNotFoundError:
        logger.info("No per-user WIC codec registrations found at %s", codec_root_path)
    except Exception as exc:
        logger.warning("Failed to enumerate WIC codecs at %s: %s", codec_root_path, exc)
    finally:
        if codec_root is not None:
            try:
                winreg.CloseKey(codec_root)
            except Exception as exc:
                logger.debug("Failed to close WIC codec root key %s: %s", codec_root_path, exc)


def apply_lockdown() -> dict[str, bool]:
    """
    Apply all registry lockdown settings.
    Saves original values to LOCKDOWN_STATE_FILE for rollback.
    Returns {setting_name: success} for each setting.
    Never raises - all exceptions are caught per-setting.
    """
    results: dict[str, bool] = {}
    state = _load_state()

    for setting in LOCKDOWN_SETTINGS:
        key = None
        try:
            key = _open_key_for_write(setting)
            _capture_original_value(state, setting, key)
            _save_state(state)  # persist the rollback value BEFORE changing anything
            winreg.SetValueEx(key, setting.value_name, 0, setting.value_type, setting.desired_value)
            logger.info("Applied lockdown setting %s -> %r at %s", setting.name, setting.desired_value, _setting_ref(setting))
            results[setting.name] = True
        except PermissionError as exc:
            if setting.requires_admin and getattr(exc, "winerror", None) == 5:
                logger.warning("Failed to apply %s at %s: requires admin elevation", setting.name, _setting_ref(setting))
            elif setting.requires_admin:
                logger.warning("Failed to apply %s at %s: requires admin elevation", setting.name, _setting_ref(setting))
            else:
                logger.error("Permission denied while applying %s at %s: %s", setting.name, _setting_ref(setting), exc)
            results[setting.name] = False
        except Exception as exc:
            logger.error("Failed to apply lockdown setting %s at %s: %s", setting.name, _setting_ref(setting), exc)
            results[setting.name] = False
        finally:
            if key is not None:
                try:
                    winreg.CloseKey(key)
                except Exception as exc:
                    logger.debug("Failed to close key for %s: %s", setting.name, exc)

    _save_state(state)

    # WIC CODEC ENUMERATION - log only in prototype.
    # Production hardening: apply deny-write ACL to
    # HKCU\SOFTWARE\Microsoft\Windows Imaging Component\WIC\Codecs\
    # via RegSetKeySecurity, preventing user-mode processes at Medium integrity
    # from registering new codecs without SPIG's knowledge.
    # This requires the windows-security crate (Rust) or win32security (Python pywin32).
    _enumerate_wic_codecs()

    return results


def restore_defaults() -> None:
    """
    Restore all registry values to their state before apply_lockdown() was called.
    Called at SPIG service stop to avoid permanently modifying the user's system.
    Never raises.
    """
    state_path = Path(LOCKDOWN_STATE_FILE)
    if not state_path.exists():
        logger.warning("Lockdown state file not found at %s; nothing to restore", state_path)
        return

    state = _load_state()
    if not state:
        logger.warning("Lockdown state at %s is empty or unreadable; nothing to restore", state_path)
        return

    restored = 0
    failed = 0

    for setting in LOCKDOWN_SETTINGS:
        saved = state.get(setting.name)
        if not isinstance(saved, dict):
            logger.info("No saved rollback entry for %s (it was never applied); skipping", setting.name)
            continue

        key = None
        try:
            if saved.get("value") == _NOT_PRESENT:
                try:
                    key = winreg.OpenKey(setting.hive, setting.key_path, 0, winreg.KEY_SET_VALUE)
                except FileNotFoundError:
                    logger.info("Key missing while restoring %s; value already absent", setting.name)
                    restored += 1
                    continue

                try:
                    winreg.DeleteValue(key, setting.value_name)
                    logger.info("Deleted value for %s to restore original absence at %s", setting.name, _setting_ref(setting))
                except FileNotFoundError:
                    logger.info("Value already absent for %s at %s", setting.name, _setting_ref(setting))
                restored += 1
            else:
                original_type = saved.get("type")
                if original_type is None:
                    raise ValueError("saved registry type missing")

                key = winreg.CreateKeyEx(setting.hive, setting.key_path, 0, _KEY_WRITE_ACCESS)
                winreg.SetValueEx(key, setting.value_name, 0, original_type, saved.get("value"))
                logger.info("Restored %s to %r at %s", setting.name, saved.get("value"), _setting_ref(setting))
                restored += 1
        except Exception as exc:
            failed += 1
            logger.error("Failed to restore %s at %s: %s", setting.name, _setting_ref(setting), exc)
        finally:
            if key is not None:
                try:
                    winreg.CloseKey(key)
                except Exception as exc:
                    logger.debug("Failed to close key for restore %s: %s", setting.name, exc)

    if failed == 0:
        try:
            state_path.unlink()
            logger.info("Deleted lockdown state file %s after successful restore", state_path)
        except Exception as exc:
            logger.warning("Restored registry values but could not delete state file %s: %s", state_path, exc)
    else:
        logger.warning("Restore completed with %d failure(s); retaining state file %s", failed, state_path)

    logger.info("Registry restoration summary: restored=%d failed=%d", restored, failed)


def verify_lockdown() -> dict[str, bool]:
    """
    Read current registry values and verify each lockdown setting is active.
    Returns {setting_name: is_correctly_applied}.
    Never raises.
    """
    results: dict[str, bool] = {}

    for setting in LOCKDOWN_SETTINGS:
        key = None
        try:
            key = _open_key_for_read(setting)
            current_value, _current_type = winreg.QueryValueEx(key, setting.value_name)
            results[setting.name] = current_value == setting.desired_value
            if not results[setting.name]:
                logger.info(
                    "Verification mismatch for %s at %s: expected=%r actual=%r",
                    setting.name,
                    _setting_ref(setting),
                    setting.desired_value,
                    current_value,
                )
        except FileNotFoundError:
            results[setting.name] = False
            logger.info("Verification missing key/value for %s at %s", setting.name, _setting_ref(setting))
        except Exception as exc:
            results[setting.name] = False
            logger.error("Failed to verify %s at %s: %s", setting.name, _setting_ref(setting), exc)
        finally:
            if key is not None:
                try:
                    winreg.CloseKey(key)
                except Exception as exc:
                    logger.debug("Failed to close key for verify %s: %s", setting.name, exc)

    return results


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description="SPIG Registry Lockdown Manager")
    parser.add_argument("action", choices=["apply", "restore", "verify", "status"])
    args = parser.parse_args()

    if args.action == "apply":
        results = apply_lockdown()
        for name, success in results.items():
            status = "OK" if success else "FAILED"
            print(f"  {status:6}  {name}")
        sys.exit(0 if all(results.values()) else 1)

    elif args.action == "restore":
        restore_defaults()
        print("Registry defaults restored.")

    elif args.action in ("verify", "status"):
        results = verify_lockdown()
        all_ok = True
        for name, active in results.items():
            status = "ACTIVE" if active else "NOT ACTIVE"
            print(f"  {status:10}  {name}")
            if not active:
                all_ok = False
        sys.exit(0 if all_ok else 1)
