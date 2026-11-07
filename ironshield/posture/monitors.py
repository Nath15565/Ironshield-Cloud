from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from typing import Any, Protocol

from .contracts import CollectionContext, PostureSettingDefinition
from .models import MachineContext, MonitorResult, PostureSetting, SettingState
from .mitigations import summarize_mitigations
from .windows_sources import (
    CancellationSignal,
    SourceResult,
    SourceStatus,
    WindowsSource,
)


class PostureMonitor(Protocol):
    monitor_id: str
    setting_definitions: tuple[PostureSettingDefinition, ...]

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult: ...


class MachineContextCollectionError(RuntimeError):
    pass


class MachineContextCollector:
    """Callable machine-context provider used before posture monitors run."""

    def __init__(self, powershell: WindowsSource) -> None:
        self.powershell = powershell

    def __call__(self, cancel_event: CancellationSignal | None = None) -> MachineContext:
        result = self.powershell.query("machine_context", cancel_event)
        data = _mapping(result.data)
        if not result.collected or data is None:
            raise MachineContextCollectionError(result.detail or result.status.value)
        machine_guid = str(_field(data, "MachineGuid") or "").strip()
        boot_time = str(_field(data, "LastBootUpTime") or "").strip()
        machine_name = str(_field(data, "ComputerName") or "").strip()
        if not machine_name:
            raise MachineContextCollectionError("Windows did not return a computer name.")
        machine_id_hash = _sha256_text(machine_guid or machine_name)
        boot_id = _sha256_text(f"{machine_id_hash}|{boot_time}")
        return MachineContext(
            machine_name=machine_name,
            machine_id_hash=machine_id_hash,
            architecture=str(_field(data, "Architecture") or ""),
            windows_caption=str(_field(data, "WindowsCaption") or ""),
            windows_version=str(_field(data, "WindowsVersion") or ""),
            windows_build=str(_field(data, "WindowsBuild") or ""),
            boot_id=boot_id,
            boot_time=boot_time,
        )


class DefenderMonitor:
    monitor_id = "defender"
    setting_definitions = (
        PostureSettingDefinition("defender.antivirus_enabled", "Microsoft Defender", "Antivirus"),
        PostureSettingDefinition("defender.real_time_protection", "Microsoft Defender", "Real-time protection"),
        PostureSettingDefinition("defender.cloud_protection", "Microsoft Defender", "Cloud-delivered protection"),
        PostureSettingDefinition("defender.behavior_monitoring", "Microsoft Defender", "Behavior monitoring"),
        PostureSettingDefinition("defender.tamper_protection", "Microsoft Defender", "Tamper Protection"),
        PostureSettingDefinition("defender.controlled_folder_access", "Microsoft Defender", "Controlled Folder Access"),
        PostureSettingDefinition("defender.security_intelligence", "Microsoft Defender", "Security intelligence"),
        PostureSettingDefinition("defender.exclusions.paths", "Microsoft Defender Exclusions", "Path exclusions"),
        PostureSettingDefinition("defender.exclusions.extensions", "Microsoft Defender Exclusions", "Extension exclusions"),
        PostureSettingDefinition("defender.exclusions.processes", "Microsoft Defender Exclusions", "Process exclusions"),
        PostureSettingDefinition("defender.scan_history", "Microsoft Defender", "Scan history summary"),
    )

    def __init__(self, powershell: WindowsSource | None = None) -> None:
        self.powershell = powershell

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        powershell = self.powershell or context.powershell
        status = powershell.query("defender_status", cancel_event)
        if status.status is SourceStatus.CANCELLED:
            preferences = _cancelled_result("powershell:defender_preferences")
        else:
            preferences = powershell.query("defender_preferences", cancel_event)
        status_data = _mapping(status.data)
        preference_data = _mapping(preferences.data)

        settings = [
            _boolean_setting(
                "defender.antivirus_enabled",
                "Microsoft Defender",
                "Antivirus",
                _field(status_data, "AntivirusEnabled"),
                status,
                context,
            ),
            _boolean_setting(
                "defender.real_time_protection",
                "Microsoft Defender",
                "Real-time protection",
                _field(status_data, "RealTimeProtectionEnabled"),
                status,
                context,
            ),
            _boolean_setting(
                "defender.behavior_monitoring",
                "Microsoft Defender",
                "Behavior monitoring",
                _field(status_data, "BehaviorMonitorEnabled"),
                status,
                context,
            ),
            _cloud_protection_setting(preference_data, preferences, context),
            _boolean_setting(
                "defender.tamper_protection",
                "Microsoft Defender",
                "Tamper Protection",
                _field(status_data, "IsTamperProtected"),
                status,
                context,
                metadata={"source_detail": _field(status_data, "TamperProtectionSource")},
            ),
        ]
        cfa_raw = _coerce_int(_field(preference_data, "EnableControlledFolderAccess"))
        if cfa_raw == 1:
            cfa_state = SettingState.ENABLED
            cfa_mode = "Enabled"
        elif cfa_raw == 2:
            cfa_state = SettingState.CONFIGURED
            cfa_mode = "Audit"
        elif cfa_raw == 0:
            cfa_state = SettingState.DISABLED
            cfa_mode = "Disabled"
        else:
            cfa_state = _state_from_source(preferences)
            cfa_mode = ""
        settings.append(
            _setting(
                "defender.controlled_folder_access",
                "Microsoft Defender",
                "Controlled Folder Access",
                {"mode": cfa_mode, "raw_value": cfa_raw} if cfa_mode else None,
                preferences,
                context,
                known=bool(cfa_mode),
                setting_state=cfa_state,
            )
        )
        intelligence = {
            "version": _field(status_data, "AntivirusSignatureVersion"),
            "age_days": _coerce_int(_field(status_data, "AntivirusSignatureAge")),
            "updated_at": _field(status_data, "AntivirusSignatureLastUpdated"),
        }
        intelligence = {
            key: value
            for key, value in intelligence.items()
            if value not in (None, "")
        }
        settings.append(
            _setting(
                "defender.security_intelligence",
                "Microsoft Defender",
                "Security intelligence",
                intelligence or None,
                status,
                context,
                known=bool(intelligence),
                setting_state=SettingState.CONFIGURED,
            )
        )
        exclusion_sources: list[SourceResult] = []
        for key, label, field_name in (
            ("defender.exclusions.paths", "Path exclusions", "ExclusionPath"),
            ("defender.exclusions.extensions", "Extension exclusions", "ExclusionExtension"),
            ("defender.exclusions.processes", "Process exclusions", "ExclusionProcess"),
        ):
            raw = _field(preference_data, field_name)
            field_source = preferences
            field_present = preference_data is not None and _has_field(preference_data, field_name)
            if field_present and _is_permission_placeholder(raw):
                field_source = SourceResult(
                    preferences.source,
                    SourceStatus.PERMISSION_LIMITED,
                    detail=f"Microsoft Defender did not expose {field_name} without elevated access.",
                )
                value = None
            elif preference_data is not None and not field_present:
                field_source = SourceResult(
                    preferences.source,
                    SourceStatus.MALFORMED,
                    detail=f"Microsoft Defender preference output omitted {field_name}.",
                )
                value = None
            else:
                value = _normalize_set(raw) if field_present else None
            exclusion_sources.append(field_source)
            settings.append(
                _setting(
                    key,
                    "Microsoft Defender Exclusions",
                    label,
                    value,
                    field_source,
                    context,
                    known=value is not None,
                    setting_state=(SettingState.CONFIGURED if value else SettingState.NOT_CONFIGURED),
                )
            )

        scan_fields = (
            "QuickScanAge",
            "FullScanAge",
            "QuickScanStartTime",
            "QuickScanEndTime",
            "FullScanStartTime",
            "FullScanEndTime",
            "AntivirusSignatureLastUpdated",
        )
        scan_history = {
            field_name: _field(status_data, field_name)
            for field_name in scan_fields
            if _field(status_data, field_name) not in (None, "")
        }
        settings.append(
            _setting(
                "defender.scan_history",
                "Microsoft Defender",
                "Scan history summary",
                scan_history or None,
                status,
                context,
                known=bool(scan_history),
                setting_state=SettingState.CONFIGURED,
            )
        )
        return _monitor_result(self.monitor_id, settings, [status, preferences, *exclusion_sources], context)


class DeviceSecurityMonitor:
    monitor_id = "device_security"
    setting_definitions = (
        PostureSettingDefinition("device.memory_integrity", "Core Isolation", "Memory Integrity (HVCI)"),
        PostureSettingDefinition("device.lsa_protection", "Local Security Authority", "LSA Protection configuration"),
        PostureSettingDefinition("device.virtualization_based_security", "Virtualization Based Security", "Virtualization Based Security"),
        PostureSettingDefinition("device.secure_boot", "Secure Boot", "Secure Boot"),
        PostureSettingDefinition("device.vulnerable_driver_blocklist", "Vulnerable Driver Blocklist", "Microsoft Vulnerable Driver Blocklist"),
    )

    def __init__(
        self,
        powershell: WindowsSource | None = None,
        registry: WindowsSource | None = None,
    ) -> None:
        self.powershell = powershell
        self.registry = registry

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        powershell = self.powershell or context.powershell
        registry = self.registry or context.registry
        device_guard = powershell.query("device_guard", cancel_event)
        sources = [device_guard]
        registry_results: dict[str, SourceResult] = {}
        for query_id in (
            "hvci_enabled",
            "lsa_run_as_ppl",
            "lsa_run_as_ppl_boot",
            "vbs_enabled",
            "vulnerable_driver_blocklist",
        ):
            if _cancelled(cancel_event):
                result = _cancelled_result(f"registry:{query_id}")
            else:
                result = registry.query(query_id, cancel_event)
            registry_results[query_id] = result
            sources.append(result)

        if _cancelled(cancel_event):
            secure_boot = _cancelled_result("powershell:secure_boot")
        else:
            secure_boot = powershell.query("secure_boot", cancel_event)
        sources.append(secure_boot)

        device_data = _mapping(device_guard.data)
        configured = _integer_set(_field(device_data, "SecurityServicesConfigured"))
        running = _integer_set(_field(device_data, "SecurityServicesRunning"))
        hvci_registry = _registry_value(registry_results["hvci_enabled"])
        hvci_value: dict[str, Any] | None
        hvci_source = device_guard
        if running is not None:
            hvci_running = 2 in running
            hvci_configured = 2 in configured if configured is not None else (
                _coerce_bool(hvci_registry) if hvci_registry is not None else hvci_running
            )
            hvci_value = {"configured": bool(hvci_configured), "running": hvci_running}
            hvci_state = (
                SettingState.ENABLED
                if hvci_running
                else SettingState.CONFIGURED
                if hvci_configured
                else SettingState.DISABLED
            )
        elif hvci_registry is not None:
            hvci_configured = _coerce_bool(hvci_registry)
            hvci_value = (
                {"configured": hvci_configured, "running": None}
                if hvci_configured is not None
                else None
            )
            hvci_state = SettingState.CONFIGURED if hvci_configured else SettingState.DISABLED
            hvci_source = registry_results["hvci_enabled"]
        else:
            hvci_value = None
            hvci_state = _state_from_source(hvci_source)

        vbs_raw = _field(device_data, "VirtualizationBasedSecurityStatus")
        vbs_number = _coerce_int(vbs_raw)
        vbs_registry = _coerce_bool(_registry_value(registry_results["vbs_enabled"]))
        vbs_source = device_guard if vbs_number is not None else registry_results["vbs_enabled"]
        if vbs_number in {0, 1, 2}:
            vbs_state = (
                SettingState.ENABLED
                if vbs_number == 2
                else SettingState.CONFIGURED
                if vbs_number == 1
                else SettingState.DISABLED
            )
            vbs_value: dict[str, Any] | None = {
                "configured": vbs_number > 0,
                "running": vbs_number == 2,
                "runtime_status": vbs_number,
            }
        elif vbs_number is not None:
            # Preserve an unfamiliar CIM status for forensic comparison, but do
            # not infer that VBS is healthy from an undocumented non-zero code.
            vbs_state = SettingState.UNKNOWN
            vbs_value = {
                "configured": None,
                "running": None,
                "runtime_status": vbs_number,
            }
        elif vbs_registry is not None:
            # The registry proves configured intent only. Neither value can
            # establish the current runtime state: policy may be pending a
            # reboot, or VBS may be active because of another supported policy.
            vbs_state = SettingState.CONFIGURED if vbs_registry else SettingState.DISABLED
            vbs_value = {
                "configured": vbs_registry,
                "running": None,
                "runtime_status": None,
            }
        else:
            vbs_state = _state_from_source(vbs_source)
            vbs_value = None

        lsa_primary = _registry_value(registry_results["lsa_run_as_ppl"])
        lsa_boot = _registry_value(registry_results["lsa_run_as_ppl_boot"])
        # RunAsPPL values 1 (UEFI variable) and 2 (registry-only) both enable
        # LSA protection; a generic boolean coercer would incorrectly mark 2
        # as unknown.
        lsa_raw = lsa_primary if lsa_primary is not None else lsa_boot
        lsa_number = _coerce_int(lsa_raw)
        lsa_configured = {0: False, 1: True, 2: True}.get(lsa_number) if lsa_number is not None else _coerce_bool(lsa_raw)
        lsa_source = (
            registry_results["lsa_run_as_ppl"]
            if lsa_primary is not None
            else registry_results["lsa_run_as_ppl_boot"]
        )
        if lsa_configured is not None:
            lsa_source = SourceResult(lsa_source.source, lsa_source.status, data=lsa_source.data,
                detail=("Saved LSA configuration is " + ("On" if lsa_configured else "Off") +
                        ". Current protection is not verified; registry preferences alone do not establish protection for this boot."),
                error_code=lsa_source.error_code)
        from ..windows_companion import lsa_boot_evidence
        lsa_boot_result = powershell.query("lsa_boot", cancel_event)
        sources.append(lsa_boot_result)
        lsa_evidence = lsa_boot_evidence(lsa_boot_result)
        if lsa_evidence:
            lsa_source = SourceResult(lsa_boot_result.source, lsa_boot_result.status,
                data=lsa_boot_result.data,
                detail="Windows WinInit event 12 confirms LSASS started protected at level 4 during this boot.")
        secure_data = _mapping(secure_boot.data)
        secure_value = _coerce_bool(_field(secure_data, "SecureBootEnabled")) if secure_boot.collected else None
        secure_source = secure_boot
        secure_metadata = {"evidence_basis": "firmware_query", "firmware_query_status": secure_boot.status.value}
        if secure_boot.status is SourceStatus.PERMISSION_LIMITED and not _cancelled(cancel_event):
            recorded_boot = registry.query("secure_boot_state", cancel_event)
            sources.append(recorded_boot)
            recorded_data = _mapping(recorded_boot.data) or {}
            recorded_value = _registry_value(recorded_boot)
            if recorded_data.get("value_type") == 4 and type(recorded_value) is int and recorded_value in (0, 1):
                secure_value = bool(recorded_value)
                secure_source = SourceResult(recorded_boot.source, SourceStatus.COLLECTED,
                    data=recorded_boot.data,
                    detail="Windows-recorded Secure Boot state. Direct firmware query requires additional privileges; this is the registry fallback.")
                secure_metadata["evidence_basis"] = "windows_recorded_boot_state"
                secure_metadata["firmware_query_detail"] = secure_boot.detail

        blocklist_value = _coerce_bool(_registry_value(registry_results["vulnerable_driver_blocklist"]))

        settings = [
            _setting(
                "device.memory_integrity",
                "Core Isolation",
                "Memory Integrity (HVCI)",
                hvci_value,
                hvci_source,
                context,
                known=hvci_value is not None,
                setting_state=hvci_state,
                metadata={
                    "security_services_configured": sorted(configured or ()),
                    "security_services_running": sorted(running or ()),
                },
            ),
            _setting(
                "device.lsa_protection",
                "Local Security Authority",
                "LSA Protection configuration",
                (
                    {
                        "configured": lsa_configured,
                        "running": True if lsa_evidence else None,
                        "registry_mode": lsa_number,
                    }
                    if lsa_configured is not None or lsa_evidence
                    else None
                ),
                lsa_source,
                context,
                known=lsa_configured is not None or bool(lsa_evidence),
                # Registry configuration cannot establish current LSASS protection:
                # boot state / firmware locking may differ from a saved preference.
                setting_state=(SettingState.ENABLED if lsa_evidence else SettingState.CONFIGURED if lsa_configured else SettingState.UNKNOWN),
                metadata={
                    "run_as_ppl": lsa_primary,
                    "run_as_ppl_boot": lsa_boot,
                    "runtime_verified": bool(lsa_evidence),
                    "boot_evidence": lsa_evidence,
                    "boot_query_status": lsa_boot_result.status.value,
                    "boot_query_detail": lsa_boot_result.detail,
                },
            ),
            _setting(
                "device.virtualization_based_security",
                "Virtualization Based Security",
                "Virtualization Based Security",
                vbs_value,
                vbs_source,
                context,
                known=vbs_value is not None,
                setting_state=vbs_state,
                metadata={
                    "runtime_status": vbs_number,
                    "configured_by_registry": vbs_registry,
                },
            ),
            _boolean_setting(
                "device.secure_boot",
                "Secure Boot",
                "Secure Boot",
                secure_value,
                secure_source,
                context,
                metadata=secure_metadata,
            ),
            _boolean_setting(
                "device.vulnerable_driver_blocklist",
                "Vulnerable Driver Blocklist",
                "Microsoft Vulnerable Driver Blocklist",
                blocklist_value,
                registry_results["vulnerable_driver_blocklist"],
                context,
            ),
        ]
        return _monitor_result(self.monitor_id, settings, sources, context)


class FirewallMonitor:
    monitor_id = "firewall"
    setting_definitions = (
        PostureSettingDefinition("firewall.domain", "Windows Firewall", "Domain profile"),
        PostureSettingDefinition("firewall.private", "Windows Firewall", "Private profile"),
        PostureSettingDefinition("firewall.public", "Windows Firewall", "Public profile"),
    )

    def __init__(self, powershell: WindowsSource | None = None) -> None:
        self.powershell = powershell

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        result = (self.powershell or context.powershell).query("firewall_profiles", cancel_event)
        rows = _rows(result.data)
        by_name = {
            str(_field(row, "Name") or "").strip().casefold(): row
            for row in rows
            if str(_field(row, "Name") or "").strip()
        }
        settings: list[PostureSetting] = []
        for profile in ("Domain", "Private", "Public"):
            row = by_name.get(profile.casefold())
            value = _coerce_bool(_field(row, "Enabled")) if row is not None else None
            settings.append(
                _boolean_setting(
                    f"firewall.{profile.casefold()}",
                    "Windows Firewall",
                    f"{profile} profile",
                    value,
                    result,
                    context,
                    metadata={
                        "default_inbound_action": _field(row, "DefaultInboundAction"),
                        "default_outbound_action": _field(row, "DefaultOutboundAction"),
                        "policy_source": _field(row, "PolicyStoreSourceType"),
                    },
                )
            )
        return _monitor_result(self.monitor_id, settings, [result], context)


class ExploitProtectionMonitor:
    monitor_id = "exploit_protection"
    setting_definitions = (
        PostureSettingDefinition("system.exploit_protection", "Windows Exploit Protection", "System mitigations"),
    )

    def __init__(self, powershell: WindowsSource | None = None) -> None:
        self.powershell = powershell

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        result = (self.powershell or context.powershell).query("exploit_protection", cancel_event)
        value = _canonical_object(result.data) if result.collected else None
        metadata = (
            {
                "configuration_hash": _canonical_hash(value),
                "mitigation_summary": summarize_mitigations(value).to_dict(),
            }
            if value is not None
            else {}
        )
        setting = _setting(
            "system.exploit_protection",
            "Windows Exploit Protection",
            "System mitigations",
            value,
            result,
            context,
            known=value is not None,
            setting_state=SettingState.CONFIGURED,
            metadata=metadata,
        )
        return _monitor_result(self.monitor_id, [setting], [result], context)


class SmartScreenMonitor:
    monitor_id = "smartscreen"
    setting_definitions = (
        PostureSettingDefinition("system.smartscreen", "Microsoft Defender SmartScreen", "SmartScreen"),
    )

    def __init__(self, registry: WindowsSource | None = None) -> None:
        self.registry = registry

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        registry = self.registry or context.registry
        results: dict[str, SourceResult] = {}
        for query_id in ("smartscreen_policy_enabled", "smartscreen_policy_level", "smartscreen_shell"):
            results[query_id] = (
                _cancelled_result(f"registry:{query_id}")
                if _cancelled(cancel_event)
                else registry.query(query_id, cancel_event)
            )
        policy_value = _registry_value(results["smartscreen_policy_enabled"])
        shell_value = _registry_value(results["smartscreen_shell"])
        if policy_value is not None:
            enabled = _coerce_bool(policy_value)
            source = results["smartscreen_policy_enabled"]
            managed = True
        elif shell_value is not None:
            normalized = str(shell_value).strip().casefold()
            if normalized in {"off", "0", "false", "disabled"}:
                enabled = False
            elif normalized in {"warn", "requireadmin", "on", "1", "true", "enabled"}:
                enabled = True
            else:
                enabled = None
            source = results["smartscreen_shell"]
            managed = False
        else:
            enabled = None
            source = results["smartscreen_policy_enabled"]
            managed = False
        setting = _boolean_setting(
            "system.smartscreen",
            "Microsoft Defender SmartScreen",
            "SmartScreen",
            enabled,
            source,
            context,
            metadata={
                "managed_by_policy": managed,
                "policy_level": _registry_value(results["smartscreen_policy_level"]),
                "shell_value": shell_value,
            },
        )
        return _monitor_result(self.monitor_id, [setting], list(results.values()), context)


class FastStartupMonitor:
    monitor_id = "fast_startup"
    setting_definitions = (
        PostureSettingDefinition("system.fast_startup", "Windows Startup", "Fast Startup"),
    )

    def __init__(self, registry: WindowsSource | None = None) -> None:
        self.registry = registry

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        result = (self.registry or context.registry).query("fast_startup", cancel_event)
        value = _coerce_bool(_registry_value(result))
        setting = _boolean_setting(
            "system.fast_startup",
            "Windows Startup",
            "Fast Startup",
            value,
            result,
            context,
        )
        return _monitor_result(self.monitor_id, [setting], [result], context)


class InstalledAntivirusMonitor:
    monitor_id = "installed_antivirus"
    setting_definitions = (
        PostureSettingDefinition("security_center.antivirus_providers", "Windows Security Providers", "Installed antivirus providers"),
    )

    def __init__(self, powershell: WindowsSource | None = None) -> None:
        self.powershell = powershell

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        result = (self.powershell or context.powershell).query("antivirus_providers", cancel_event)
        providers: list[dict[str, Any]] | None = None
        effective_result = result
        if result.collected:
            raw_rows = _rows(result.data)
            valid_shape = isinstance(result.data, Mapping) or (
                isinstance(result.data, list) and len(raw_rows) == len(result.data)
            )
            valid_shape = valid_shape and all(_field(row, "displayName") not in (None, "") for row in raw_rows)
            if not valid_shape:
                effective_result = SourceResult(
                    result.source,
                    SourceStatus.MALFORMED,
                    detail="Windows Security Center returned malformed antivirus provider data.",
                )
            else:
                providers = []
            for row in raw_rows if valid_shape else ():
                providers.append(
                    {
                        "display_name": _field(row, "displayName"),
                        "instance_guid": _field(row, "instanceGuid"),
                        "product_state": _coerce_int(_field(row, "productState")),
                        "product_path": _field(row, "pathToSignedProductExe"),
                        "reporting_path": _field(row, "pathToSignedReportingExe"),
                        "timestamp": _field(row, "timestamp"),
                    }
                )
            if providers is not None:
                providers.sort(key=lambda item: str(item.get("display_name") or "").casefold())
        setting = _setting(
            "security_center.antivirus_providers",
            "Windows Security Providers",
            "Installed antivirus providers",
            providers,
            effective_result,
            context,
            known=providers is not None,
            setting_state=(SettingState.CONFIGURED if providers else SettingState.NOT_CONFIGURED),
            metadata={"provider_count": len(providers or ())} if providers is not None else {},
        )
        return _monitor_result(self.monitor_id, [setting], [effective_result], context)


class WindowsMaintenanceMonitor:
    monitor_id = "windows_maintenance"
    setting_definitions = (
        PostureSettingDefinition(
            "maintenance.windows_update",
            "Windows Update",
            "Available updates",
        ),
        PostureSettingDefinition(
            "maintenance.pending_restart",
            "Windows Update",
            "Pending restart",
        ),
    )

    def __init__(self, powershell: WindowsSource | None = None) -> None:
        self.powershell = powershell

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        powershell = self.powershell or context.powershell
        update_result = powershell.query("windows_update", cancel_event)
        restart_result = (
            _cancelled_result("powershell:pending_restart")
            if _cancelled(cancel_event)
            else powershell.query("pending_restart", cancel_event)
        )
        update_data = _mapping(update_result.data)
        effective_update = update_result
        pending_count = _coerce_int(_field(update_data, "PendingCount"))
        if update_result.collected and pending_count is None:
            effective_update = SourceResult(
                update_result.source,
                SourceStatus.MALFORMED,
                detail="Windows Update output omitted a numeric PendingCount.",
            )
            update_value = None
        else:
            update_value = (
                {
                    "pending_count": pending_count,
                    "reboot_required_count": _coerce_int(
                        _field(update_data, "RebootRequiredCount")
                    ),
                    "pending_titles": _normalize_set(
                        _field(update_data, "PendingTitles")
                    ),
                    "last_successful_update_id": _field(
                        update_data, "LastSuccessfulUpdateId"
                    ),
                    "last_successful_update_title": _field(
                        update_data, "LastSuccessfulUpdateTitle"
                    ),
                    "last_successful_update": _field(
                        update_data, "LastSuccessfulUpdateTime"
                    ),
                }
                if pending_count is not None
                else None
            )

        restart_data = _mapping(restart_result.data)
        pending_restart = _coerce_bool(_field(restart_data, "PendingRestart"))
        effective_restart = restart_result
        if restart_result.collected and pending_restart is None:
            effective_restart = SourceResult(
                restart_result.source,
                SourceStatus.MALFORMED,
                detail="Pending restart output omitted a boolean PendingRestart.",
            )
        settings = [
            _setting(
                "maintenance.windows_update",
                "Windows Update",
                "Available updates",
                update_value,
                effective_update,
                context,
                known=update_value is not None,
                setting_state=SettingState.CONFIGURED,
            ),
            _setting(
                "maintenance.pending_restart",
                "Windows Update",
                "Pending restart",
                pending_restart,
                effective_restart,
                context,
                known=pending_restart is not None,
                setting_state=(
                    SettingState.ENABLED
                    if pending_restart
                    else SettingState.DISABLED
                ),
                metadata={
                    "component_based_servicing": _field(
                        restart_data, "ComponentBasedServicing"
                    ),
                    "windows_update": _field(restart_data, "WindowsUpdate"),
                    "pending_file_rename": _field(
                        restart_data, "PendingFileRename"
                    ),
                    "update_exe_volatile": _field(
                        restart_data, "UpdateExeVolatile"
                    ),
                },
            ),
        ]
        return _monitor_result(
            self.monitor_id,
            settings,
            [effective_update, effective_restart],
            context,
        )


class DeviceConfigurationMonitor:
    monitor_id = "device_configuration"
    setting_definitions = (
        PostureSettingDefinition(
            "device.os_volume_encryption",
            "Device Encryption",
            "OS-volume encryption",
        ),
        PostureSettingDefinition(
            "system.uac",
            "User Account Control",
            "User Account Control",
        ),
    )

    def __init__(
        self,
        powershell: WindowsSource | None = None,
        registry: WindowsSource | None = None,
    ) -> None:
        self.powershell = powershell
        self.registry = registry

    def collect(
        self,
        context: CollectionContext,
        cancel_event: CancellationSignal | None = None,
    ) -> MonitorResult:
        powershell = self.powershell or context.powershell
        registry = self.registry or context.registry
        encryption_result = powershell.query("bitlocker_os_volume", cancel_event)
        uac_result = (
            _cancelled_result("registry:uac_enable_lua")
            if _cancelled(cancel_event)
            else registry.query("uac_enable_lua", cancel_event)
        )
        encryption_data = _mapping(encryption_result.data)
        explicitly_applicable = _coerce_bool(
            _field(encryption_data, "Applicable")
        )
        encryption_value = None
        if encryption_result.collected and encryption_data is not None:
            encryption_value = {
                "mount_point": _field(encryption_data, "MountPoint"),
                "volume_type": _field(encryption_data, "VolumeType"),
                "volume_status": _field(encryption_data, "VolumeStatus"),
                "protection_status": _field(
                    encryption_data, "ProtectionStatus"
                ),
                "encryption_percentage": _coerce_int(
                    _field(encryption_data, "EncryptionPercentage")
                ),
                "encryption_method": _field(
                    encryption_data, "EncryptionMethod"
                ),
            }
        if explicitly_applicable is False:
            encryption_value = None
            encryption_state = SettingState.NOT_APPLICABLE
            encryption_known = False
        else:
            protection = str(
                _field(encryption_data, "ProtectionStatus") or ""
            ).strip().casefold()
            if protection in {"on", "1", "protectionon"}:
                encryption_state = SettingState.ENABLED
                encryption_known = True
            elif protection in {"off", "0", "protectionoff"}:
                encryption_state = SettingState.DISABLED
                encryption_known = True
            else:
                encryption_state = _state_from_source(encryption_result)
                encryption_known = False
        uac_value = _coerce_bool(_registry_value(uac_result))
        settings = [
            _setting(
                "device.os_volume_encryption",
                "Device Encryption",
                "OS-volume encryption",
                encryption_value,
                encryption_result,
                context,
                known=encryption_known,
                setting_state=encryption_state,
                applicable=explicitly_applicable,
            ),
            _boolean_setting(
                "system.uac",
                "User Account Control",
                "User Account Control",
                uac_value,
                uac_result,
                context,
            ),
        ]
        return _monitor_result(
            self.monitor_id,
            settings,
            [encryption_result, uac_result],
            context,
        )


def default_monitors(
    powershell: WindowsSource | None = None,
    registry: WindowsSource | None = None,
) -> tuple[PostureMonitor, ...]:
    return (
        DefenderMonitor(powershell),
        DeviceSecurityMonitor(powershell, registry),
        FirewallMonitor(powershell),
        ExploitProtectionMonitor(powershell),
        SmartScreenMonitor(registry),
        FastStartupMonitor(registry),
        InstalledAntivirusMonitor(powershell),
        WindowsMaintenanceMonitor(powershell),
        DeviceConfigurationMonitor(powershell, registry),
    )


def _cloud_protection_setting(
    data: Mapping[str, Any] | None,
    result: SourceResult,
    context: CollectionContext,
) -> PostureSetting:
    maps_reporting = _coerce_int(_field(data, "MAPSReporting"))
    block_at_first_seen_disabled = _coerce_bool(_field(data, "DisableBlockAtFirstSeen"))
    if maps_reporting is None:
        enabled = None
    else:
        # MAPSReporting is the cloud-delivered protection switch. Block at
        # first sight is related context, but disabling that sub-feature does
        # not mean cloud-delivered protection itself is off.
        enabled = maps_reporting > 0
    return _boolean_setting(
        "defender.cloud_protection",
        "Microsoft Defender",
        "Cloud-delivered protection",
        enabled,
        result,
        context,
        metadata={
            "maps_reporting": maps_reporting,
            "submit_samples_consent": _field(data, "SubmitSamplesConsent"),
            "disable_block_at_first_seen": block_at_first_seen_disabled,
        },
    )


def _boolean_setting(
    key: str,
    component: str,
    label: str,
    raw_value: Any,
    source_result: SourceResult,
    context: CollectionContext,
    *,
    metadata: Mapping[str, Any] | None = None,
) -> PostureSetting:
    value = raw_value if isinstance(raw_value, bool) else _coerce_bool(raw_value)
    return _setting(
        key,
        component,
        label,
        value,
        source_result,
        context,
        known=value is not None,
        setting_state=(SettingState.ENABLED if value else SettingState.DISABLED),
        metadata=metadata,
    )


def _setting(
    key: str,
    component: str,
    label: str,
    value: Any,
    source_result: SourceResult,
    context: CollectionContext,
    *,
    known: bool,
    setting_state: SettingState | None = None,
    metadata: Mapping[str, Any] | None = None,
    applicable: bool | None = None,
) -> PostureSetting:
    state = (
        SettingState.NOT_APPLICABLE
        if setting_state is SettingState.NOT_APPLICABLE
        else (setting_state or SettingState.CONFIGURED)
        if known
        else _state_from_source(source_result)
    )
    detail = source_result.detail
    if source_result.collected and not known:
        detail = detail or "The value was not exposed by this Windows source."
    setting_metadata = dict(metadata or {})
    setting_metadata.update(
        {
            "source_status": source_result.status.value,
            "source_detail": source_result.detail,
            "source_error_code": source_result.error_code,
        }
    )
    setting_applicable = (
        source_result.status is not SourceStatus.UNSUPPORTED
        if applicable is None
        else bool(applicable)
    )
    return PostureSetting.create(
        key,
        component,
        label,
        state,
        value if known else None,
        source_result.source,
        explanation=detail,
        applicable=setting_applicable,
        monitor_id=_monitor_id_for_setting(key),
        metadata=setting_metadata,
    )


def _monitor_result(
    monitor_id: str,
    settings: Iterable[PostureSetting],
    sources: Iterable[SourceResult],
    context: CollectionContext,
) -> MonitorResult:
    source_items = tuple(sources)
    status = _aggregate_status(source_items)
    details = "; ".join(item.detail for item in source_items if item.detail)
    source_labels = tuple(f"{item.source} [{item.status.value}]" for item in source_items)
    return MonitorResult.create(
        monitor_id,
        settings,
        status.value,
        details,
        source_labels,
    )


def _aggregate_status(results: tuple[SourceResult, ...]) -> SourceStatus:
    if not results:
        return SourceStatus.UNAVAILABLE
    collected = sum(item.collected for item in results)
    if collected == len(results):
        return SourceStatus.COLLECTED
    if collected:
        return SourceStatus.PARTIAL
    for status in (
        SourceStatus.CANCELLED,
        SourceStatus.TIMEOUT,
        SourceStatus.PERMISSION_LIMITED,
        SourceStatus.MALFORMED,
        SourceStatus.UNSUPPORTED,
        SourceStatus.UNAVAILABLE,
    ):
        if any(item.status is status for item in results):
            return status
    return SourceStatus.UNAVAILABLE


def _state_from_source(result: SourceResult) -> SettingState:
    if result.status is SourceStatus.UNSUPPORTED:
        return SettingState.NOT_APPLICABLE
    if result.status in {
        SourceStatus.TIMEOUT,
        SourceStatus.PERMISSION_LIMITED,
        SourceStatus.UNAVAILABLE,
        SourceStatus.CANCELLED,
    }:
        return SettingState.UNAVAILABLE
    return SettingState.UNKNOWN


def _monitor_id_for_setting(setting_id: str) -> str:
    if setting_id.startswith("defender."):
        return "defender"
    if setting_id == "device.os_volume_encryption" or setting_id == "system.uac":
        return "device_configuration"
    if setting_id.startswith("device."):
        return "device_security"
    if setting_id.startswith("firewall."):
        return "firewall"
    if setting_id == "system.exploit_protection":
        return "exploit_protection"
    if setting_id == "system.smartscreen":
        return "smartscreen"
    if setting_id == "system.fast_startup":
        return "fast_startup"
    if setting_id.startswith("security_center."):
        return "installed_antivirus"
    if setting_id.startswith("maintenance."):
        return "windows_maintenance"
    return setting_id.split(".", 1)[0]


def _mapping(value: Any) -> Mapping[str, Any] | None:
    return value if isinstance(value, Mapping) else None


def _rows(value: Any) -> list[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, Mapping)]
    return []


def _field(data: Mapping[str, Any] | None, name: str) -> Any:
    if data is None:
        return None
    if name in data:
        return data[name]
    normalized = name.casefold()
    for key, value in data.items():
        if str(key).casefold() == normalized:
            return value
    return None


def _has_field(data: Mapping[str, Any], name: str) -> bool:
    normalized = name.casefold()
    return any(str(key).casefold() == normalized for key in data)


def _is_permission_placeholder(value: Any) -> bool:
    items = value if isinstance(value, (list, tuple, set)) else [value]
    for item in items:
        text = str(item).strip().casefold()
        if text.startswith("n/a:") and (
            "administrator" in text or "access" in text or "permission" in text
        ):
            return True
    return False


def _normalize_set(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, (list, tuple, set)) else [value]
    selected: dict[str, str] = {}
    for item in items:
        text = str(item).strip()
        if text:
            selected.setdefault(text.casefold(), text)
    return [selected[key] for key in sorted(selected)]


def _integer_set(value: Any) -> set[int] | None:
    if value is None:
        return None
    items = value if isinstance(value, (list, tuple, set)) else [value]
    result: set[int] = set()
    for item in items:
        number = _coerce_int(item)
        if number is None:
            return None
        result.add(number)
    return result


def _coerce_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in {0, 1}:
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().casefold()
        if normalized in {"1", "true", "enabled", "enable", "on", "yes"}:
            return True
        if normalized in {"0", "false", "disabled", "disable", "off", "no"}:
            return False
    return None


def _coerce_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _registry_value(result: SourceResult) -> Any:
    data = _mapping(result.data)
    if not result.collected or data is None or not bool(data.get("found")):
        return None
    return data.get("value")


def _canonical_object(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _canonical_object(value[key]) for key in sorted(value, key=lambda item: str(item).casefold())}
    if isinstance(value, list):
        return [_canonical_object(item) for item in value]
    return value


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def _cancelled(cancel_event: CancellationSignal | None) -> bool:
    return bool(cancel_event is not None and cancel_event.is_set())


def _cancelled_result(source: str) -> SourceResult:
    return SourceResult(source, SourceStatus.CANCELLED, detail="Collection was cancelled.")
