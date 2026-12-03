// Copyright 2026 The Signalith authors
// SPDX-License-Identifier: Apache-2.0

package ingest

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jrsamsanchez/signalith/internal/datamodel"
)

// Every field name an event brings becomes a field in its daily index's
// mapping, and OpenSearch caps how many one index can have (the template
// sets index.mapping.total_fields.limit). The parsers emit a fixed set of
// names, but generic JSON records, syslog structured data and CEF
// extensions carry names the sender chooses. Without limits, one sender
// inventing names could fill a day's mapping, after which OpenSearch
// rejects every event that brings a field not yet mapped, including
// legitimate ones. So names other than the known ones below are checked
// and budgeted; the ones that do not pass are dropped from the event and
// counted, and their values stay in the raw message.
const (
	// maxFieldNameLen is the longest sender-chosen field name kept.
	maxFieldNameLen = 128
	// maxFieldDepth is how many dot-separated parts a name may have;
	// OpenSearch maps each part as an object field.
	maxFieldDepth = 5
	// maxFieldsPerEvent caps the fields of one event. Known fields are
	// always kept.
	maxFieldsPerEvent = 200
	// maxNewNamesPerIndex caps the field names (counting each dotted
	// prefix, as OpenSearch does) that events may add to one daily index
	// beyond the known fields, for all servers together: each server that
	// stored events in the last 10 minutes gets an equal share, and at
	// least minNamesPerServer (see Pipeline.Servers). With the known
	// fields it stays well under the template's limit (totalFieldsLimit), which
	// leaves room for names added before a restart.
	maxNewNamesPerIndex = 1000
	// minNamesPerServer is the smallest share of maxNewNamesPerIndex one
	// server gets, however many share it. Past a handful of servers the
	// shares add up to more than the budget, and the mapping guard
	// (mappingStop) keeps the index under OpenSearch's limit.
	minNamesPerServer = 100
	// senderShare is the part of an index's budget one sender (an agent
	// token, else an address) may use up, so that one sender's made-up
	// names cannot leave none for the others' fields for the rest of the
	// day (ING-216).
	senderShare = 2
	// maxClashes caps the type clashes kept for the log between two
	// writes.
	maxClashes = 20
)

// namesBudget is one server's share of maxNewNamesPerIndex when servers
// store events.
func namesBudget(servers int) int {
	return max(minNamesPerServer, maxNewNamesPerIndex/max(servers, 1))
}

// knownFields maps the field names Signalith itself produces to their
// OpenSearch types. The index template maps every one of them up front, so
// a sender cannot give one a different type first, and an event made only
// of known fields can always be stored however full the mapping is.
var knownFields = func() map[string]string {
	const kw, long, double = "keyword", "long", "double"
	m := map[string]string{
		"@timestamp":     "date",
		"message":        "text",
		"datamodel":      kw,
		"device_time":    kw,
		"dropped_fields": long,
		// The time a syslog line without a zone states (DeviceClockField).
		DeviceClockField: kw,

		// The marker on every event and risk event the "Load sample data"
		// feature writes (datamodel.SampleField). It is mapped up front so it
		// survives the known-fields-only retry and never uses a day's
		// new-name budget; handleFields leaves it out of the fields rail.
		datamodel.SampleField: kw,

		// Where each event came from (origin.go): mapped up front so they
		// survive the known-fields-only retry.
		IntakeField: kw, TokenField: kw, TokenIDField: kw, SenderField: kw, TokenPurposeField: kw,
		ReceivedField: "date", StoredField: "date",

		// Windows and Linux parsers.
		"src_host": kw, "logon_type_name": kw, "member": kw,
		// Sysmon process fields that Sigma rules match on.
		"original_file_name": kw, "process_description": kw, "process_product": kw,
		"process_company": kw, "process_file_version": kw, "process_integrity_level": kw,
		"process_current_directory": kw, "process_guid": kw, "parent_process_guid": kw,
		"parent_process_id": long, "parent_user": kw, "logon_id": kw,
		// Sysmon fields not yet in a data model: the call stack of a process
		// access, where a remote thread starts, and a registry rename's new
		// name.
		"call_trace": kw, "start_address": kw, "start_module": kw, "start_function": kw,
		"registry_new_path": kw, "registry_event_type": kw,
		"loaded_file_hash": kw, "loaded_original_file_name": kw, "loaded_file_description": kw,
		"loaded_file_product": kw, "loaded_file_company": kw,
		// PowerShell script blocks: which part of a long script an event is,
		// and its text. Script blocks run to 20,000 characters, past what a
		// keyword indexes, and rules match words inside them, so the text is
		// a wildcard field (see IndexTemplate).
		"script_part": long, "script_parts": long, "script_block_text": "wildcard",
		// A scheduled task (Security 4698): its name and its definition,
		// XML that rules search for words inside, as for script blocks.
		"task_name": kw, "task_content": "wildcard", "task_command": kw, "task_arguments": kw,
		// An object access (Security 4663): what kind of object, its path
		// and name whatever the kind, and the access asked for.
		"object_type": kw, "object_path": kw, "object_name": kw, "access_list": kw, "access_mask": kw,
		// A service installed (System 7045): its name, the command it runs
		// (a path, or a whole command line), its type, start type and
		// account, and the log's provider.
		"service_name": kw, "service_path": kw, "service_type": kw, "service_start_type": kw, "service_account": kw,
		"provider": kw,
		// Whether a Sysmon network connection's source is an IPv6 address,
		// and the service name of its destination port (smtp, ftp).
		"src_is_ipv6": kw, "dest_port_name": kw,
		// A Sysmon named pipe event (17, 18): the pipe and whether it was
		// created or connected to. An alternate data stream's (Sysmon 15)
		// hashes as Sysmon lists them, and its contents, text that rules
		// search for words inside.
		"pipe_name": kw, "pipe_event_type": kw, "file_hashes": kw, "file_contents": "wildcard",
		// A logon's (Security 4624 and 4625) logon process and account SID,
		// and for a 4624 the SID of the account that asked for it, its key
		// length, impersonation level, elevation and outbound account.
		"logon_process": kw, "user_sid": kw, "src_user_sid": kw, "key_length": long, "impersonation_level": kw,
		"restricted_admin_mode": kw, "target_outbound_user": kw, "target_outbound_domain": kw, "virtual_account": kw,
		"elevated_token": kw,
		// The process that asked for a service install (Security 4697).
		"client_process_id": long,
		// An object access's access list with the names of its codes
		// added (WriteData for %%4417), a network share access (Security 5145) and a directory
		// object change (Security 5136), whose values (security
		// descriptors) rules search words inside.
		"access_names": kw, "share_name": kw, "share_path": kw, "share_target": kw,
		"ad_object_guid": kw, "ad_object_class": kw, "ad_attribute": kw, "ad_value": "wildcard", "ad_operation": kw,
		// A handle asked for or an operation on an object (Security 4656,
		// 4661 and 4662): the server that owns it and its properties; a
		// registry value changed (4657); a Kerberos ticket asked for
		// (4768 and 4769); a logon with explicit credentials (4648); a
		// connection the filtering platform allowed or blocked (5156, 5157).
		"object_server": kw, "object_properties": kw, "src_user_domain": kw, "target_info": kw,
		"filter_rtid": kw, "layer_name": kw, "layer_rtid": kw,
		// User accounts and groups changed (Security 4720, 4726, 4728,
		// 4732, 4738, 4756), the audit policy changed (4719) and a domain
		// trust created (4706).
		"object_domain": kw, "object_sid": kw, "member_sid": kw, "sam_account_name": kw, "display_name": kw,
		"user_principal_name": kw, "primary_group_id": kw, "allowed_to_delegate_to": kw, "old_uac_value": kw,
		"new_uac_value": kw, "user_account_control": kw, "sid_history": kw, "audit_category": kw,
		"audit_subcategory": kw, "audit_subcategory_guid": kw, "audit_policy_changes": kw, "trust_type": kw,
		"trust_direction": kw, "trust_attributes": kw,
		"registry_operation": kw, "registry_value_type": kw, "registry_old_value_data": kw,
		"kerberos_service": kw, "kerberos_service_sid": kw, "kerberos_status": kw, "ticket_options": kw,
		"ticket_encryption_type": kw, "pre_auth_type": kw, "cert_issuer": kw, "cert_serial": kw, "cert_thumbprint": kw,
		// NTLM credential checks (4776), computer accounts (4741, 4742), an
		// account renamed (4781), certificates requested and issued
		// (4886, 4887) and Sysmon's raw disk reads (9).
		"ntlm_status": kw, "dns_host_name": kw, "service_principal_names": "wildcard", "old_object": kw,
		"cert_request_id": kw, "cert_requester": kw, "cert_attributes": "wildcard", "cert_disposition": kw,
		"cert_subject_key_id": kw, "cert_subject": kw, "device": kw,
		// The data of the System log events the parser reads besides
		// services installed (systemEvents), by name (SystemDataField).
		"system_param1": kw, "system_param2": kw, "system_param3": kw, "system_param4": kw, "system_binary": kw,
		"system_subject_user_name": kw, "system_subject_domain_name": kw, "system_channel": kw,
		"system_backup_path": kw, "system_hive_name_length": kw, "system_hive_name": kw, "system_keys_updated": kw,
		"system_dirty_pages": kw, "system_caption": kw, "system_message": "wildcard",
		// An Application log event's data values, one per line.
		"event_data": "wildcard",
		// The data of the Windows logs the parser reads by name
		// (ChannelDataField): firewall rules and settings changed, BITS
		// transfer jobs, app packages installed, WMI subscriptions,
		// Remote Desktop sessions, app shortcuts added, SMB guest logons
		// refused and exploit protection blocks.
		"firewall_action": kw, "firewall_active": kw, "firewall_application_path": kw, "firewall_direction": kw,
		"firewall_edge_traversal": kw, "firewall_embedded_context": kw, "firewall_error_code": kw, "firewall_flags": kw,
		"firewall_local_addresses": kw, "firewall_local_only_mapped": kw, "firewall_local_ports": kw,
		"firewall_loose_source_mapped": kw, "firewall_modifying_application": kw, "firewall_modifying_user": kw,
		"firewall_origin": kw, "firewall_policy_app_id": kw, "firewall_profiles": kw, "firewall_protocol": kw,
		"firewall_remote_addresses": kw, "firewall_remote_machine_authorization_list": kw, "firewall_remote_ports": kw,
		"firewall_remote_user_authorization_list": kw, "firewall_rule_id": kw, "firewall_rule_name": kw,
		"firewall_rule_status": kw, "firewall_schema_version": kw, "firewall_security_options": kw,
		"firewall_service_name": kw, "firewall_setting_type": kw, "firewall_setting_value": kw,
		"firewall_setting_value_display": kw, "firewall_setting_value_size": kw, "firewall_setting_value_string": kw,
		"firewall_store_type":           kw,
		"bits_client_process_start_key": kw, "bits_file_count": kw, "bits_job_id": kw, "bits_job_owner": kw,
		"bits_job_title": kw, "bits_local_name": kw, "bits_process_id": kw, "bits_process_path": kw,
		"bits_remote_name": kw, "bits_user": kw,
		"appx_calling_process": kw, "appx_deployment_operation": kw, "appx_deployment_options": kw,
		"appx_detailed_message_info": kw, "appx_error_code": kw, "appx_error_file_info": kw, "appx_external_location": kw,
		"appx_flags": kw, "appx_flags_high": kw, "appx_has_full_trust": kw, "appx_has_win32alacarte": kw,
		"appx_is_centennial": kw, "appx_is_in_place_update": kw, "appx_is_in_related_set": kw, "appx_is_optional": kw,
		"appx_is_package_encrypted": kw, "appx_is_package_using_bdc": kw, "appx_is_streaming_package": kw,
		"appx_main_package_family_name": kw, "appx_mount_point": kw, "appx_package_display_name": kw,
		"appx_package_flags": kw, "appx_package_flags2": kw, "appx_package_full_name": kw, "appx_package_source_uri": kw,
		"appx_package_type": kw, "appx_path": kw, "appx_policy_reason": kw, "appx_rollback_detailed_message_info": kw,
		"appx_rollback_error_file_info": kw, "appx_storage_id": kw, "appx_system_volume": kw, "appx_target_platform": kw,
		"wmi_client_machine": kw, "wmi_client_process_id": kw, "wmi_component": kw, "wmi_consumer": kw, "wmi_ess": kw,
		"wmi_id": kw, "wmi_namespace": kw, "wmi_namespace_name": kw, "wmi_operation": kw, "wmi_possible_cause": kw,
		"wmi_processid": kw, "wmi_provider_name": kw, "wmi_query": kw, "wmi_queryid": kw, "wmi_result_code": kw,
		"wmi_user":    kw,
		"rdp_address": kw, "rdp_session_id": kw, "rdp_user": kw, "shell_app_id": kw, "shell_flags": kw, "shell_name": kw,
		"smbclient_server_name": kw, "smbclient_server_name_length": kw, "smbclient_user_name": kw,
		"smbclient_user_name_length": kw, "mitigation_image_name": kw, "mitigation_image_name_length": kw,
		"mitigation_process_command_line": kw, "mitigation_process_command_line_length": kw,
		"mitigation_process_create_time": kw, "mitigation_process_id": kw, "mitigation_process_path": kw,
		"mitigation_process_path_length": kw, "mitigation_process_protection": kw,
		"mitigation_process_section_signature_level": kw, "mitigation_process_signature_level": kw,
		"mitigation_process_start_key": kw, "mitigation_required_signature_level": kw, "mitigation_signature_level": kw,
		"appmodel_application_name": kw, "appmodel_image_name": kw, "appmodel_message": kw, "appmodel_package_name": kw, "appmodel_process_id": kw, "appxpackaging_subject_name": kw, "dnsclient_query_name": kw, "dnsclient_query_options": kw, "dnsclient_query_results": kw, "dnsclient_query_status": kw, "dnsclient_query_type": kw, "driver_argument1": kw, "driver_argument2": kw, "driver_argument3": kw, "driver_argument4": kw, "driver_instance_id": kw, "driver_lifetime_id": kw, "driver_major_code": kw, "driver_minor_code": kw, "driver_status": kw, "iisconfig_config_path": kw, "iisconfig_configuration": kw, "iisconfig_edit_operation_type": kw, "iisconfig_effective_location_path": kw, "iisconfig_new_value": kw, "iisconfig_old_value": kw, "iisconfig_physical_path": kw, "lsa_event_count_total": kw, "lsa_event_orginal": kw, "lsa_sid_list": kw, "lsa_target_domain_name": kw, "lsa_target_logon_guid": kw, "lsa_target_logon_id": kw, "lsa_target_user_name": kw, "lsa_target_user_sid": kw, "ntlm_caller_pid": kw, "ntlm_client_domain_name": kw, "ntlm_client_luid": kw, "ntlm_client_user_name": kw, "ntlm_domain_name": kw, "ntlm_mechanism_oid": kw, "ntlm_process_name": kw, "ntlm_schannel_name": kw, "ntlm_schannel_type": kw, "ntlm_target_name": kw, "ntlm_user_name": kw, "ntlm_workstation_name": kw, "openssh_payload": kw, "openssh_process": kw, "taskscheduler_path": kw, "taskscheduler_priority": kw, "taskscheduler_process_id": kw, "taskscheduler_task_name": kw, "taskscheduler_user_name": kw,
		"mitigation_target_thread_create_time": kw, "mitigation_target_thread_id": kw,
		// Security log events no data model holds, by name
		// (ChannelDataField); a certificate template's contents and a
		// filter's conditions are long text rules search words inside.
		"security_access_mask": kw, "security_account_domain": kw, "security_account_name": kw, "security_action": kw,
		"security_authentication_package": kw, "security_callout_key": kw, "security_callout_name": kw,
		"security_change_type": kw, "security_class_id": kw, "security_class_name": kw, "security_client_address": kw,
		"security_client_process_id": kw, "security_compatible_ids": kw, "security_conditions": "wildcard",
		"security_count_of_credentials_returned": kw, "security_dcdnsname": kw, "security_device_description": kw,
		"security_device_id": kw, "security_failure_reason": kw, "security_filter_id": kw, "security_filter_key": kw,
		"security_filter_name": kw, "security_filter_type": kw, "security_handle_id": kw, "security_hardware_ids": kw,
		"security_layer_id": kw, "security_layer_key": kw, "security_layer_name": kw, "security_location_information": kw,
		"security_logon_id": kw, "security_logon_process_name": kw, "security_master_key_id": kw,
		"security_new_template_content": "wildcard", "security_new_time": kw, "security_object_name": kw,
		"security_object_server": kw, "security_object_type": kw, "security_old_template_content": "wildcard",
		"security_previous_time": kw, "security_privilege_list": kw, "security_process_creation_time": kw,
		"security_process_id": kw, "security_process_name": kw, "security_provider_context_key": kw,
		"security_provider_context_name": kw, "security_provider_context_type": kw, "security_provider_key": kw,
		"security_provider_name": kw, "security_read_operation": kw, "security_recovery_key_id": kw,
		"security_recovery_server": kw, "security_request_type": kw, "security_return_code": kw,
		"security_security_descriptor": kw, "security_service": kw, "security_sid_list": kw, "security_source_sid": kw,
		"security_source_user_name": kw, "security_subject_domain_name": kw, "security_subject_logon_id": kw,
		"security_subject_user_name": kw, "security_subject_user_sid": kw, "security_target_domain_name": kw,
		"security_target_name": kw, "security_target_sid": kw, "security_target_user_name": kw,
		"security_template_content": "wildcard", "security_template_dsobject_fqdn": kw,
		"security_template_internal_name": kw, "security_template_oid": kw, "security_template_schema_version": kw,
		"security_template_version": kw, "security_transmitted_services": kw, "security_type": kw,
		"security_user_name": kw, "security_user_sid": kw, "security_vendor_ids": kw, "security_weight": kw,
		"security_workstation_name": kw,
		// Linux audit records (auditd.go): each field as auditd names it,
		// the names of an ENRICHED record's numbers (auditd_uid_name), and
		// a program's arguments one by one and joined, which rules search
		// for words inside, as they do its command line (proctitle).
		"auditd_type": kw, "auditd_id": kw, "auditd_argc": kw, "auditd_execve_command": "wildcard", "auditd_proctitle": "wildcard",
		"auditd_syscall": kw, "auditd_syscall_name": kw, "auditd_arch": kw, "auditd_arch_name": kw, "auditd_success": kw,
		"auditd_exit": kw, "auditd_exe": kw, "auditd_comm": kw, "auditd_key": kw, "auditd_name": kw, "auditd_nametype": kw,
		"auditd_cwd": kw, "auditd_unit": kw, "auditd_op": kw, "auditd_res": kw, "auditd_acct": kw, "auditd_pid": kw,
		"auditd_ppid": kw, "auditd_uid": kw, "auditd_euid": kw, "auditd_auid": kw, "auditd_gid": kw, "auditd_uid_name": kw,
		"auditd_euid_name": kw, "auditd_auid_name": kw, "auditd_gid_name": kw, "auditd_tty": kw, "auditd_ses": kw,
		"auditd_hostname": kw, "auditd_addr": kw, "auditd_terminal": kw, "auditd_data": "wildcard", "auditd_items": kw,
		"auditd_mode": kw, "auditd_ouid": kw, "auditd_ouid_name": kw, "auditd_subj": kw,
		"auditd_a0": kw, "auditd_a1": kw, "auditd_a2": kw, "auditd_a3": kw, "auditd_a4": kw, "auditd_a5": kw, "auditd_a6": kw, "auditd_a7": kw, "auditd_a8": kw, "auditd_a9": kw, "auditd_a10": kw, "auditd_a11": kw, "auditd_a12": kw, "auditd_a13": kw, "auditd_a14": kw, "auditd_a15": kw, "auditd_a16": kw, "auditd_a17": kw, "auditd_a18": kw, "auditd_a19": kw, "auditd_a20": kw, "auditd_a21": kw, "auditd_a22": kw, "auditd_a23": kw, "auditd_a24": kw, "auditd_a25": kw, "auditd_a26": kw, "auditd_a27": kw, "auditd_a28": kw, "auditd_a29": kw, "auditd_a30": kw, "auditd_a31": kw,
		// An sshd line whose client address cannot be told from text the
		// client sent (see ambiguousSSH).
		"src_ambiguous": kw,

		// Syslog receiver, including the CIM names CEF keys map to.
		"facility": kw, "severity": kw, "severity_id": long, "msgid": kw, "sequence": long,
		"dvc": kw, "dvc_host": kw, "direction": kw, "vendor_action": kw, "dest_user": kw,
		"bytes_in": long, "bytes_out": long, "src_mac": kw, "dest_mac": kw,
		"src_nt_domain": kw, "dest_nt_domain": kw, "src_translated_ip": kw, "dest_translated_ip": kw,
		"src_translated_port": long, "dest_translated_port": long, "src_interface": kw, "dest_interface": kw,
		"url": kw, "http_method": kw, "http_user_agent": kw, "file_name": kw, "file_path": kw,
		"file_hash": kw, "file_size": long, "category": kw,
		"cef_version": kw, "cef_vendor": kw, "cef_product": kw, "cef_device_version": kw,
		"leef_version": kw, "leef_vendor": kw, "leef_product": kw, "leef_device_version": kw,

		// OpenTelemetry log records (OTLP).
		"service": kw, "trace_id": kw, "span_id": kw, "otel_scope": kw,

		// osquery (internal/endpoint).
		"endpoint_id": kw, "file_old_path": kw, "user_id": kw, "inventory_type": kw,

		// Wazuh alerts (wazuh.go).
		"benchmark": kw, "wazuh_rule_level": long, "wazuh_rule_groups": kw, "wazuh_agent_id": kw,
		"wazuh_agent_name": kw, "wazuh_agent_ip": kw, "wazuh_manager": kw, "wazuh_decoder": kw,
		"wazuh_location": kw, "wazuh_win_event_id": kw,

		// Risk events.
		"group_key": kw, "risk_score": double, "risk_base_score": double,

		// Vulnerability scans: a CVSS score has a decimal (9.8), which a
		// long would cut to 9 in sorts, charts and stats.
		"cvss": double,
		// An EPSS score and percentile are fractions (0.944).
		"epss": double, "epss_percentile": double,
		// A connection's length in seconds (Zeek, Suricata): 0.4 s would
		// be 0 as a long.
		"duration": double,

		// Network sensors (zeek.go, suricata.go): the fixed extras each
		// log type keeps besides its data model fields, so sensor data
		// never uses a day's field budget.
		"zeek_history": kw, "zeek_missed_bytes": long, "zeek_local_orig": kw, "zeek_local_resp": kw,
		"zeek_trans_depth": long, "zeek_note": kw, "zeek_sub": kw, "zeek_fuid": kw, "zeek_source": kw,
		"zeek_analyzers": kw, "zeek_rejected": kw, "zeek_qclass_name": kw, "zeek_rtt": double,
		"zeek_established": kw, "zeek_resumed": kw, "zeek_curve": kw, "zeek_next_protocol": kw,
		"zeek_cert_chain_fps": kw, "zeek_is_orig": kw, "zeek_seen_bytes": long, "zeek_missing_bytes": long,
		"zeek_peer":    kw,
		"suricata_gid": long, "suricata_rev": long, "suricata_flow_state": kw, "suricata_flow_reason": kw,
		"suricata_alerted": kw, "suricata_in_iface": kw, "suricata_tx_id": long, "suricata_app_proto": kw,
		"suricata_file_state": kw, "suricata_file_stored": kw, "suricata_payload_printable": "text",
		"suricata_event_type": kw, "suricata_anomaly_type": kw, "suricata_anomaly_event": kw,
		// A Suricata event type no mapping knows: its own object as JSON
		// text, one field however many keys it has.
		"suricata_detail": "text",
		// Sensor health: Zeek capture_loss and stats, Suricata stats.
		"capture_loss_percent": double, "packets_received": long, "packets_dropped": long,
		"drop_percent": double, "uptime_seconds": long, "sensor_interface": kw,
		// The status line of a sensor the install script built
		// (sensorstatus.go). rules_updated stays text, like device_time:
		// it is the sensor's word, not a time Signalith checked.
		"sensor_role": kw, "sensor_version": kw, "zeek_version": kw, "suricata_version": kw,
		"fluentbit_version": kw, "sensor_zeek_running": kw, "sensor_suricata_running": kw,
		"sensor_link": kw, "rules_updated": kw, "rules_count": long, "rules_update": kw,
		"disk_free_percent": double, "disk_free_bytes": long, "sensor_disk_encrypted": kw,
		"sensor_time_synced": kw, "sensor_warnings": kw,

		// AWS CloudTrail (cloudtrail.go): the caller's name as Splunk's AWS
		// add-on names it, and a call's whole parameters and response as
		// JSON text, which rules search for words inside.
		"user_name": kw, "request_parameters": "wildcard", "response_elements": "wildcard",
	}
	// And the record's own fields, by CloudTrail's names.
	for _, k := range cloudTrailMapped {
		m[k] = kw
	}
	// Azure records (azure.go): the record's own fields, and the
	// resources an Entra ID audit record changed, as JSON text.
	for _, k := range azureMapped {
		m[k] = kw
	}
	m["properties.targetResources"] = "wildcard"
	// Whether a user or an app made an Entra ID change, as Splunk's add-on
	// names it.
	m["src_user_type"] = kw
	// Microsoft 365 audit records (o365.go): the record's own fields, and
	// its record type by name.
	for _, k := range o365Mapped {
		m[k] = kw
	}
	// Google Cloud log entries (gcp.go): the entry's own fields.
	for _, k := range gcpMapped {
		m[k] = kw
	}
	// Okta System Log events (okta.go): the event's own fields.
	for _, k := range oktaMapped {
		m[k] = kw
	}
	// GitHub audit log events (github.go): the event's own fields.
	for _, k := range githubMapped {
		m[k] = kw
	}
	// Kubernetes audit events (kubernetes.go): the event's own fields,
	// some deeper than a sender's names may go.
	for _, k := range kubernetesMapped {
		m[k] = kw
	}
	// The fields the shipped cloud rules read (rulefields.go).
	for _, k := range cloudRuleFields {
		m[k] = kw
	}
	// And the lists of objects they read inside, as JSON text.
	for _, k := range cloudTrailLists {
		m[k] = "wildcard"
	}
	add := func(fs []datamodel.Field) {
		for _, f := range fs {
			if strings.HasPrefix(f.Name, "_") {
				continue // _time and _raw are @timestamp and message
			}
			if _, ok := m[f.Name]; ok {
				continue
			}
			switch f.Type {
			case "number":
				m[f.Name] = long
			case "text":
				m[f.Name] = "text"
			default:
				m[f.Name] = kw
			}
		}
	}
	add(datamodel.Common)
	for _, model := range datamodel.Models {
		add(model.Fields)
	}
	return m
}()

// SampleField is the keyword field that marks a document as sample data
// (see the sample package). Its value is the load's ID.
const SampleField = datamodel.SampleField

// knownObjects are the objects the known fields' dotted names make
// (properties, properties.status), which no value may take the name of.
var knownObjects = func() map[string]bool {
	m := map[string]bool{}
	for k := range knownFields {
		for i := range len(k) {
			if k[i] == '.' {
				m[k[:i]] = true
			}
		}
	}
	return m
}()

// knownPrefix reports whether a dotted name's parts start with a known
// field, which would become an object.
func knownPrefix(parts []string) bool {
	for i := 1; i < len(parts); i++ {
		if KnownField(strings.Join(parts[:i], ".")) {
			return true
		}
	}
	return false
}

// KnownField reports whether Signalith's own parsers produce a field name,
// so the index template maps it and events always keep it.
func KnownField(name string) bool {
	_, ok := knownFields[name]
	return ok
}

// validFieldName reports whether a sender-chosen name can become a field:
// at most maxFieldNameLen bytes of letters, digits and _ - @ : /, parts
// separated by single dots, at most maxFieldDepth parts, and not starting
// with _ (OpenSearch reserves those names) or another symbol. A part may
// end in {}, as Splunk names the values in a list (targetResources{}.type).
func validFieldName(name string) bool {
	if name == "" || len(name) > maxFieldNameLen || !utf8.ValidString(name) {
		return false
	}
	depth := 1
	partStart := true
	for i, r := range name {
		switch {
		case r == '{':
			// {} after a part's name, then the part's end or another {}.
			if partStart || !strings.HasPrefix(name[i:], "{}") || i+2 < len(name) && name[i+2] != '.' && name[i+2] != '{' {
				return false
			}
		case r == '}':
			if i == 0 || name[i-1] != '{' {
				return false
			}
		case r == '.':
			if partStart {
				return false // leading dot or two in a row
			}
			depth++
			partStart = true
			continue
		case unicode.IsLetter(r) || unicode.IsDigit(r) || r == '@':
		case r == '_' || r == '-' || r == ':' || r == '/':
			if partStart {
				return false
			}
		default:
			return false
		}
		partStart = false
	}
	return !partStart && depth <= maxFieldDepth
}

// fieldBudget keeps the names each daily index has been given on this
// server, for its share of maxNewNamesPerIndex. It is per server run; the template's field limit
// leaves room for what earlier runs added, and write retries an event with
// only its known fields if OpenSearch still turns it away.
type fieldBudget struct {
	mu      sync.Mutex
	indices map[string]*indexNames // by index name
	// clashes are the type clashes limitTo found since takeClashes, and
	// rejected the values a field's type in an index could not take.
	clashes  []TypeClash
	rejected int64
	// pins gives the fields an index was made with a type for (see
	// Rollover.Pinned), which a new index's names start with.
	pins func(index string) map[string]byte
}

// PinnedBy is the TypeClash.First of a field whose type Signalith set
// when it made the index (Rollover.carryTypes).
const PinnedBy = "pinned type"

type indexNames struct {
	// day is the newest day the budget was counted for: the index's own
	// for a daily index, the day being written for a monthly one.
	day string
	// granted is how many names (counting dotted prefixes) the budget
	// granted on day.
	granted int
	// paths holds each name and dotted prefix added: true for an object
	// (a prefix of a longer name), false for a value.
	paths map[string]bool
	// bySender counts the names each sender added.
	bySender map[string]int
	// kinds is the kind of value (valueKind) that first gave each name
	// added its type in the index, and firstBy the sender that sent it.
	kinds   map[string]byte
	firstBy map[string]string
	// clashed holds the names whose type clash was reported.
	clashed map[string]bool
	// pinsRead is whether the index's pins were added (seedPins).
	pinsRead bool
}

// seedPins adds the fields the index was made with a type for, as typed
// by PinnedBy: the index's mapping has them whatever a sender sent first.
func (ix *indexNames) seedPins(pins map[string]byte) {
	for k, kind := range pins {
		parts := strings.Split(k, ".")
		ok := true
		for i := 1; i < len(parts) && ok; i++ {
			isObject, seen := ix.paths[strings.Join(parts[:i], ".")]
			ok = !seen || isObject
		}
		if isObject := ix.paths[k]; !ok || isObject {
			continue // not as the mapping has it: left as seen
		}
		for i := 1; i < len(parts); i++ {
			ix.paths[strings.Join(parts[:i], ".")] = true
		}
		ix.paths[k], ix.kinds[k], ix.firstBy[k] = false, kind, PinnedBy
	}
}

// TypeClash is a sender-chosen field whose value a daily index cannot
// index: OpenSearch typed the name by the first value it got that day (a
// number, say), and this value is of another kind (text), so it is kept in
// the event but not searchable by the field (ING-07). First is the sender
// that sent the first value, Sender the one whose value clashed: "token:"
// and an agent token's ID, or "addr:" and an address.
type TypeClash struct {
	Index, Field, First, Sender string
}

// Kinds of value, as OpenSearch's dynamic mapping types them.
const (
	kindOther  byte = iota // objects and lists: not checked
	kindString             // keyword: takes any value
	kindNumber
	kindBool
)

// valueKind is the kind of v.
func valueKind(v any) byte {
	switch v.(type) {
	case string:
		return kindString
	case bool:
		return kindBool
	case int, int32, int64, uint, uint32, uint64, float32, float64, json.Number:
		return kindNumber
	}
	return kindOther
}

// fits reports whether a field typed by a value of kind takes v.
func fits(kind byte, v any) bool {
	got := valueKind(v)
	if kind == kindString || kind == kindOther || got == kindOther || got == kind {
		return true
	}
	s, text := v.(string)
	switch kind {
	case kindNumber:
		_, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		return text && err == nil
	case kindBool:
		return text && (s == "true" || s == "false")
	}
	return true
}

// takeClashes returns the type clashes found since the last call, and
// how many values were not indexed for their type.
func (b *fieldBudget) takeClashes() ([]TypeClash, int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, n := b.clashes, b.rejected
	b.clashes, b.rejected = nil, 0
	return c, n
}

// usePins makes new indices' names start with the fields r pinned.
func (b *fieldBudget) usePins(r *Rollover) {
	if r == nil {
		return
	}
	b.mu.Lock()
	if b.pins == nil {
		b.pins = r.Pinned
	}
	b.mu.Unlock()
}

// limit is limitTo with the whole budget, as on a server alone, for no
// sender in particular.
func (b *fieldBudget) limit(index, day, oldest string, f map[string]any) int {
	return b.limitTo(index, day, oldest, "", f, maxNewNamesPerIndex, false, nil)
}

// hasUnknown reports whether an event has a field Signalith does not
// produce itself.
func hasUnknown(f map[string]any) bool {
	for k := range f {
		if !KnownField(k) {
			return true
		}
	}
	return false
}

// limitTo drops the fields of an event (going to index, on day) that are
// invalid, over the per-event cap, clash with a known field or with how
// the index already maps the name, or do not fit the index's budget of
// budget names (this server's share), or of sender's share of it
// (1/senderShare; none for sender ""). With full, the index's mapping is
// near OpenSearch's limit (mappingStop), and no new name is granted;
// names granted before still pass. It returns how many it dropped, and
// gives lost, when set, each name it dropped with its value, so the
// value can be kept in the raw event (keepDropped). A name that is
// invalid only for its spaces, such as "User Name", is renamed with _
// for each run of them (User_Name) when that name is free, instead of
// being dropped. oldest is the first day an event can still be written
// to; budgets of earlier days are forgotten. A monthly index's budget
// starts again on each new day, as a daily index's does.
func (b *fieldBudget) limitTo(index, day, oldest, sender string, f map[string]any, budget int, full bool, lost func(k string, v any)) int {
	var unknown []string
	for k := range f {
		if !KnownField(k) {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return 0
	}
	// Sorted, so which names an event keeps does not depend on map order,
	// and "a" is seen before "a.b".
	slices.Sort(unknown)
	dropped := 0
	drop := func(k string) {
		if lost != nil {
			lost(k, f[k])
		}
		delete(f, k)
		dropped++
	}
	if len(f) > maxFieldsPerEvent {
		keep := max(maxFieldsPerEvent-(len(f)-len(unknown)), 0)
		for _, k := range unknown[keep:] {
			drop(k)
		}
		unknown = unknown[:keep]
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	ix := b.indices[index]
	if ix == nil {
		if b.indices == nil {
			b.indices = map[string]*indexNames{}
		}
		for k, old := range b.indices {
			if old.day < oldest {
				delete(b.indices, k)
			}
		}
		ix = &indexNames{day: day, paths: map[string]bool{}, bySender: map[string]int{},
			kinds: map[string]byte{}, firstBy: map[string]string{}, clashed: map[string]bool{}}
		b.indices[index] = ix
	} else if day > ix.day && !strings.Contains(index, ix.day) {
		// A monthly index (its name has no day) on a new day: the day's
		// budget starts again, as a new daily index's would, and the
		// names it holds stay known. Its mapping is kept in bounds by
		// MonthFieldsClose and mappingStop. Without this, one noisy day
		// used up the monthly index's budget until the first day it was
		// written aged past oldest, about a week.
		ix.day = day
		ix.granted = 0
		clear(ix.bySender)
	}
	if !ix.pinsRead && b.pins != nil {
		// The pins of the index, once this server knows them (it made
		// the index, or a check read its mapping): asked until then, so
		// events that came first do not leave the index unpinned here.
		if pins := b.pins(index); pins != nil {
			ix.pinsRead = true
			ix.seedPins(pins)
		}
	}
	for _, k := range unknown {
		if !validFieldName(k) {
			name, ok := spacedName(k, f)
			if !ok {
				drop(k)
				continue
			}
			f[name] = f[k]
			delete(f, k)
			k = name
		}
		if isObject, seen := ix.paths[k]; seen {
			if isObject {
				drop(k) // "a" when the index already has "a.b"
			} else if kind, ok := ix.kinds[k]; ok && !fits(kind, f[k]) {
				// The value is kept, as it would be anyway; every one
				// not indexed is counted, and reported once per index
				// and name. (A true or false field refuses the whole
				// event instead, which the bulk result counts.)
				if kind == kindNumber {
					b.rejected++
				}
				if !ix.clashed[k] && len(b.clashes) < maxClashes {
					ix.clashed[k] = true
					b.clashes = append(b.clashes, TypeClash{Index: index, Field: k, First: ix.firstBy[k], Sender: sender})
				}
			}
			continue
		}
		parts := strings.Split(k, ".")
		if knownPrefix(parts) {
			drop(k) // "user.name" would turn the known field user into an object
			continue
		}
		if knownObjects[k] {
			drop(k) // a value "properties.status" where properties.status.errorCode is mapped
			continue
		}
		added, clash := 1, false
		for i := 1; i < len(parts); i++ {
			isObject, seen := ix.paths[strings.Join(parts[:i], ".")]
			if !seen {
				added++
			} else if !isObject {
				clash = true // "a.b" when the index already has a value "a"
				break
			}
		}
		if clash || full || ix.granted+added > budget || sender != "" && ix.bySender[sender]+added > budget/senderShare {
			drop(k)
			continue
		}
		if sender != "" {
			ix.bySender[sender] += added
		}
		ix.granted += added
		for i := 1; i < len(parts); i++ {
			ix.paths[strings.Join(parts[:i], ".")] = true
		}
		ix.paths[k] = false
		ix.kinds[k] = valueKind(f[k])
		ix.firstBy[k] = sender
	}
	return dropped
}

// spacedName returns name with each run of spaces replaced by one _ (and
// spaces at either end trimmed) when that makes it a valid name that is
// not taken in f, is not a field Signalith produces and is not reserved.
func spacedName(name string, f map[string]any) (string, bool) {
	if !strings.Contains(name, " ") {
		return "", false
	}
	out := strings.Join(strings.Fields(name), "_")
	if !validFieldName(out) || KnownField(out) || Reserved(out) {
		return "", false
	}
	if _, taken := f[out]; taken {
		return "", false
	}
	return out, true
}

// onlyKnown removes every field Signalith does not produce itself and
// returns how many it removed, giving lost, when set, each one removed.
func onlyKnown(f map[string]any, lost func(k string, v any)) int {
	n := 0
	for k, v := range f {
		if !KnownField(k) {
			if lost != nil {
				lost(k, v)
			}
			delete(f, k)
			n++
		}
	}
	return n
}

// maxKeptBytes caps the text keepDropped adds to one event's message.
const maxKeptBytes = 64 << 10

// keepDropped adds the fields left out of an event (lost, by name) to its
// message, the raw event users search as _raw, as name=value pairs in
// name order, so their values can still be found: a record with its own
// message would otherwise lose them. A pair whose name and value the
// message already holds as a pair (a record stored whole as its message,
// or a CEF line its fields came from, see holdsPair) is not added again.
// At most maxKeptBytes are added; the rest is marked with "...".
func keepDropped(f map[string]any, lost map[string]any) {
	if len(lost) == 0 {
		return
	}
	msg, _ := f["message"].(string)
	var sb strings.Builder
	for _, k := range slices.Sorted(maps.Keys(lost)) {
		v, ok := keptValue(lost[k])
		if !ok || holdsPair(msg, k, v) {
			continue
		}
		pair := quoteKept(k) + "=" + quoteKept(v)
		if sb.Len()+len(pair)+1 > maxKeptBytes {
			sb.WriteString(" ...")
			break
		}
		sb.WriteByte(' ')
		sb.WriteString(pair)
	}
	if sb.Len() == 0 {
		return
	}
	if strings.TrimSpace(msg) == "" {
		f["message"] = sb.String()[1:]
		return
	}
	f["message"] = msg + sb.String()
}

// holdsPair reports whether msg holds the name k with the value v right
// after it, as k=v, k="v", "k":v or "k": "v" (a CEF line, key=value text
// or a JSON record): the name not part of a longer name, and the value
// not the start of a longer value. A name and a value each found
// elsewhere in msg do not count, so a short value such as 1 or true is
// not lost because the text holds it somewhere.
func holdsPair(msg, k, v string) bool {
	if k == "" {
		return false
	}
	for i := 0; ; {
		j := strings.Index(msg[i:], k)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(k)
		i = start + 1
		if start > 0 && pairPart(msg[start-1]) {
			continue
		}
		rest := msg[end:]
		quoted := false
		if strings.HasPrefix(rest, `"`) && start > 0 && msg[start-1] == '"' {
			rest, quoted = rest[1:], true
		}
		rest = strings.TrimLeft(rest, " ")
		switch {
		case strings.HasPrefix(rest, "="):
		case quoted && strings.HasPrefix(rest, ":"):
		default:
			continue
		}
		rest = strings.TrimLeft(rest[1:], " ")
		rest = strings.TrimPrefix(rest, `"`)
		if strings.HasPrefix(rest, v) && (len(rest) == len(v) || !pairPart(rest[len(v)])) {
			return true
		}
	}
}

// pairPart reports whether c continues a name or a value, rather than
// ending it.
func pairPart(c byte) bool {
	return c == '_' || c == '.' || c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// keptValue is a dropped field's value as text, and false for none.
func keptValue(v any) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", false
	case string:
		return x, strings.TrimSpace(x) != ""
	case json.Number:
		return x.String(), true
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), true
	case int64:
		return strconv.FormatInt(x, 10), true
	case bool:
		return strconv.FormatBool(x), true
	case map[string]any, []any:
		b, err := json.Marshal(x)
		return string(b), err == nil
	}
	return fmt.Sprint(v), true
}

// quoteKept quotes a name or value that has spaces, quotes or = in it.
func quoteKept(s string) string {
	if strings.ContainsAny(s, " \t\r\n=\"") {
		return strconv.Quote(s)
	}
	return s
}

// dayOf is the index day of a time.
func dayOf(t time.Time) string { return t.UTC().Format("2006.01.02") }

// FieldType returns the OpenSearch type the index template maps a field
// Signalith produces to (keyword, long, double, ip, date, text or
// wildcard), and false for a name it leaves to dynamic mapping.
func FieldType(name string) (string, bool) {
	t, ok := knownFields[name]
	return t, ok
}
