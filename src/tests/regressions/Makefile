# Unified analysisd / pipeline regression suite.
# Run from src/ after a normal server build (live objects + libs):
#
#   make TARGET=server -j$(nproc)
#   make -f tests/regressions/Makefile
#   make -f tests/regressions/Makefile check
#
# Or from src/:
#   make regression

CC ?= cc
CFLAGS += -I./ -I./headers -I./analysisd -I./external/compat -Wall -Wextra
CFLAGS += -DARGV0=\"ossec-analysisd\"

EVENTINFO_OBJS = analysisd/eventinfo-live.o analysisd/eventinfo_list-live.o
CORRELATION_OBJS = $(EVENTINFO_OBJS) analysisd/correlation_shard-live.o
# -lcrypto: OSHash_Create pulls randombytes via shared.a (ANT-2026-3WKK50NE).
BASIC_LIBS = -Wl,--start-group shared.a os_regex.a -Wl,--end-group -lpcre2-8 -lm -lpthread -lssl -lcrypto

REGRESSION_BINS = \
	issue_1079_last_events_uaf \
	issue_correlation_agent_shard \
	issue_1748_sid_list_crash \
	issue_prev_matched_race \
	issue_1274_auth_ipv6_key \
	issue_authd_name_traversal \
	issue_2065_sender_counter \
	issue_fbj3la25_rids_counter_reload \
	issue_ja2nxew1_reject_log \
	issue_qy1shlvv_syslog_tcp_idle \
	issue_2bepxi8w_syslog_tcp_frame \
	issue_0uftkhqj_rootcheck_path_hashes \
	issue_583m5xox_winreg_stack \
	issue_si19uf16_winreg_path_trunc \
	issue_ql3rs46y_winreg_ctrlz \
	issue_ncimijxh_inotify_overflow \
	issue_odwfehac_dirtb_leak \
	issue_ch7fo833_long_path_trunc \
	issue_fznf7ml7_diff_hash_leak \
	issue_1611_local_ip_bind \
	issue_addrconfig_wildcard_bind \
	issue_cokwp8l0_connect_dns \
	issue_1668_agent_hostname \
	issue_1668_ossecalert_hostname \
	unmerge_path_traversal \
	jsonout_default \
	issue_1814_control_chars \
	issue_cleanevent_date_oob \
	issue_1953_xml_recursion \
	xml_attributes_recursion \
	issue_2100_authd_ssl \
	issue_authd_reject_log \
	getalert_empty_filename \
	getalert_skipped_record \
	issue_1o4bcxpr_createpid \
	issue_ave66yb6_report_store \
	issue_wi6tbpfx_cdb_value \
	issue_wjnd95he_win_wildcard \
	issue_u64thxi1_ipv6_disconnect \
	issue_7odkfi8f_alert_day_read \
	issue_dxpirjgm_realtime_dir_replace \
	issue_16qlz097_realtime_rename \
	issue_uiz5i46o_realtime_path_len \
	issue_zno1mxtc_eventlog_dll_cache \
	issue_5bg289fd_bmpstring_cn \
	issue_r3zy7cwm_field_null_decoder \
	rule_comment_fields \
	issue_json_log_decoder \
	issue_q0uytpgc_udp_newline \
	issue_9q8lr4ny_syslog_placeholder \
	issue_id0hqx1v_field_add_int \
	issue_nceh7rb6_json_rotate_flag \
	issue_ygx1kkkt_dated_log_tail \
	issue_9knxmd94_wildcard_cap \
	issue_localfile_multi_wildcard \
	issue_xgbemx7h_glob_percent \
	issue_nmapg_version_comma \
	issue_snortfull_year_timestamp \
	issue_zetcrc9n_modsec_overflow \
	issue_ajjellsq_db_symlink \
	issue_5z4ox04e_agent_info_symlink \
	issue_c82ab02v_location_id \
	issue_see999rq_srcip_quote \
	issue_pttdw7pw_ipv6_case \
	issue_z12l5byr_filename_split \
	issue_8wbhq0qf_timeout_readd \
	issue_fr6dkh31_smtp_timeout \
	issue_m3w3ljeq_report_leak \
	multiline_underflow \
	win_network_path \
	checksum_short_message \
	issue_empty_ciphertext \
	issue_bf_partial_block \
	issue_aes_stale_cleartext \
	issue_readsecmsg_short_frame \
	issue_agent_recv_counter_store \
	issue_remoted_nofile_agents \
	issue_keys_same_second \
	issue_win_execd_cmd_injection \
	issue_win_timeout_server_blocked \
	issue_logs_symlink_nofollow \
	issue_ar_location_injection \
	issue_ads_stream_overflow \
	issue_win_parent_folder \
	issue_win_push_name_traversal \
	issue_syscheck_prefix_sum_size \
	issue_syscheck_extract_token \
	issue_bind_unix_chmod_race \
	issue_backup_agent_dir_swap \
	issue_read_dir_path_overflow \
	issue_ossecalert_field_injection \
	issue_rootcheck_json_empty_name \
	issue_3vn001l2_prefilter_retire \
	issue_c186ep5n_nodiff_size \
	issue_96vsxf8b_diff_store_symlink \
	issue_2138nb95_report_changes_symlink \
	issue_j8xf7lcx_file_max_size \
	issue_4t9f7xiq_diff_store \
	issue_mbh20u16_dirfd_walk \
	issue_s3eu4a19_crawler_dns \
	issue_ktgcyz58_getalert_headers \
	issue_35jw8ghu_log_rollover \
	issue_rnce3so7_syslog_long_line \
	issue_h2jmyhxz_maild_subject_underflow \
	issue_3wkk50ne_oshash_collisions \
	issue_8sti0q1e_syscheck_linear_miss \
	issue_fim_periodic_delete \
	issue_fim_registry_delete \
	issue_fim_registry_empty_key \
	issue_fim_wow64_sysnative \
	issue_6wl10qqz_dir_depth \
	issue_2d3xma3w_decoder_field_leak \
	issue_tzmhdq9m_decoder_info_race \
	issue_rbaky685_syscheck_slot_exhaustion \
	issue_j9qhsfrd_fts_location_newline \
	issue_pwed0r2h_demux_push_wait \
	issue_4ojpklvk_fts_store_size \
	issue_mqq5w9cu_ig_queue \
	issue_grfznie0_csyslog_spaces \
	issue_dj9ev0kp_json_overlong \
	issue_913_nul_in_log \
	issue_k99okmjp_journald_rotation \
	issue_9hsm6ma8_long_line_pieces \
	issue_rer9koy9_popen_keep_command \
	issue_1yeqlyn9_journald_field_bounds \
	issue_54azkai7_max_lines \
	issue_9lqq1bms_osregex_bytes \
	issue_7me0g28i_decoder_redos \
	issue_pund7vet_ar_conf_symlink \
	issue_myqz0org_ossec_alert_leak \
	issue_5t5qgo1d_authd_agent_limit \
	issue_zo60j6e9_authd_pass \
	issue_rxuwsl9z_csyslog_escape \
	issue_sint56ko_dbd_alertid_sqli \
	issue_snxgrhga_execd_null_deref \
	issue_2lgojr12_execd_user_dup \
	issue_nnt5qozk_execd_permanent_timeout \
	issue_ghsa_p82h_execd_srcip \
	issue_u9risggm_fopen_regular \
	issue_kzajsoet_syscheck_fifo \
	issue_1hue1bmj_ossecalert_drain \
	issue_9uqvlix8_ifconfig_inject \
	issue_cdykrrho_comma_dir \
	issue_w5qjuux2_symlink_race \
	issue_ae2i21jq_pid_sleep \
	issue_a2e6nwzb_ps_budget \
	issue_rootcheck_scan_bounds \
	issue_b5y9piu1_policy_owner \
	issue_x2iu8bsu_maild_donotgroup \
	issue_czg2brko_maild_gran_split \
	issue_rxknzj1n_smtp_dot_escape \
	issue_739qmecr_readsecmsg_uncompress \
	issue_2nlm3gpl_crypto_method_auth \
	issue_reflected_manager_msg \
	sonicwall_thread_match \
	issue_sid_list_noisy_agent \
	issue_matched_other_source \
	issue_markgroup_dup_link \
	issue_custom_alert_token_reexpand \
	issue_alerts_log_blank_line \
	issue_rootcheck_db_index \
	issue_win_fim_unicode_paths \
	issue_v1et38ca_queue_cloexec \
	issue_7gfaz6g7_link_owner \
	issue_uhnk_indent_split \
	issue_c0rc0vnh_budget_rewind \
	issue_qc8gksjf_modsec_skip \
	issue_logcollector_rotation \
	issue_2508_fim_maint_race \
	issue_2538_symlink_hash \
	issue_syscheckd_posix_hardening \
	issue_syscheckd_medium_related \
	issue_analysisd_low_hardening \
	issue_csyslogd_low_hardening \
	issue_manager_daemons_low_hardening \
	issue_logcollector_low_hardening \
	issue_syscheckd_low_hardening \
	issue_win_logcollector_low_hardening \
	issue_win_syscheckd_low_hardening \
	issue_related_low_hardening \
	issue_analysisd_bugs \
	issue_win_rootcheck_bugs \
	issue_remaining_ordinary_bugs \
	issue_win_file_diff \
	issue_460_qa_fixes \
	issue_win_openssl_no_load_config

.PHONY: all check clean

all: $(REGRESSION_BINS)

check: all
	@failed=0; \
	for bin in $(REGRESSION_BINS); do \
		echo "=== $$bin ==="; \
		./$$bin || failed=1; \
	done; \
	echo "=== issue_ghsa_p82h_ip_customblock.sh ==="; \
	sh tests/regressions/issue_ghsa_p82h_ip_customblock.sh || failed=1; \
	if [ $$failed -ne 0 ]; then \
		echo "FAIL: one or more regression tests failed"; \
		exit 1; \
	fi; \
	echo "PASS: all analysisd regressions"

issue_1079_last_events_uaf: tests/regressions/issue_1079_last_events_uaf.c $(EVENTINFO_OBJS) shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_1079_last_events_uaf.c $(EVENTINFO_OBJS) $(BASIC_LIBS)

issue_correlation_agent_shard: tests/regressions/issue_correlation_agent_shard.c $(CORRELATION_OBJS) shared.a
	$(CC) $(CFLAGS) -DARGV0=\"issue_correlation_agent_shard\" \
		-o $@ tests/regressions/issue_correlation_agent_shard.c $(CORRELATION_OBJS) $(BASIC_LIBS)

issue_1748_sid_list_crash: tests/regressions/issue_1748_sid_list_crash.c $(EVENTINFO_OBJS) shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_1748_sid_list_crash.c $(EVENTINFO_OBJS) $(BASIC_LIBS)

issue_prev_matched_race: tests/regressions/issue_prev_matched_race.c $(EVENTINFO_OBJS) shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_prev_matched_race.c $(EVENTINFO_OBJS) $(BASIC_LIBS)

issue_authd_name_traversal: \
		tests/regressions/issue_authd_name_traversal.c addagent/validate.o shared.a os_crypto.a
	$(CC) $(CFLAGS) -I./addagent -o $@ \
		tests/regressions/issue_authd_name_traversal.c addagent/validate.o \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

issue_1274_auth_ipv6_key: tests/regressions/issue_1274_auth_ipv6_key.c addagent/validate.o shared.a os_crypto.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_1274_auth_ipv6_key.c addagent/validate.o \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

issue_2065_sender_counter: tests/regressions/issue_2065_sender_counter.c os_crypto.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_2065_sender_counter.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-FBJ3LA25: persist agent rids before OS_FreeKeys (reload/shutdown).
issue_fbj3la25_rids_counter_reload: tests/regressions/issue_fbj3la25_rids_counter_reload.c os_crypto.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_fbj3la25_rids_counter_reload.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-JA2NXEW1: remoted pre-auth rejection logging must burst-limit.
issue_ja2nxew1_reject_log: tests/regressions/issue_ja2nxew1_reject_log.c \
		remoted/reject_log.c shared.a
	$(CC) $(CFLAGS) -I./remoted -o $@ \
		tests/regressions/issue_ja2nxew1_reject_log.c remoted/reject_log.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# remoted must raise RLIMIT_NOFILE to fit one rids file per agent.
issue_remoted_nofile_agents: tests/regressions/issue_remoted_nofile_agents.c \
		remoted/nofile.c shared.a
	$(CC) $(CFLAGS) -I./remoted -o $@ \
		tests/regressions/issue_remoted_nofile_agents.c remoted/nofile.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto


# ANT-2026-QY1SHLVV: syslog TCP workers must release idle/dead clients.
issue_qy1shlvv_syslog_tcp_idle: tests/regressions/issue_qy1shlvv_syslog_tcp_idle.c \
		remoted/syslog_tcp_idle.c shared.a
	$(CC) $(CFLAGS) -I./remoted -o $@ \
		tests/regressions/issue_qy1shlvv_syslog_tcp_idle.c remoted/syslog_tcp_idle.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-2BEPXI8W: TCP syslog must drain every complete line per recv.
issue_2bepxi8w_syslog_tcp_frame: \
		tests/regressions/issue_2bepxi8w_syslog_tcp_frame.c \
		remoted/syslog_tcp_frame.c shared.a
	$(CC) $(CFLAGS) -I./remoted -o $@ \
		tests/regressions/issue_2bepxi8w_syslog_tcp_frame.c \
		remoted/syslog_tcp_frame.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-0UFTKHQJ: rootcheck path/hashes must not come from inside the name.
issue_0uftkhqj_rootcheck_path_hashes: \
		tests/regressions/issue_0uftkhqj_rootcheck_path_hashes.c \
		analysisd/decoders/rootcheck.c shared.a
	$(CC) $(CFLAGS) -DOSSEC_ROOTCHECK_TEST \
		-DROOTCHECK_DIR=\"queue/rootcheck\" \
		-I./analysisd -c analysisd/decoders/rootcheck.c \
		-o analysisd/decoders/rootcheck-0uft.o
	$(CC) $(CFLAGS) -DOSSEC_ROOTCHECK_TEST \
		-DROOTCHECK_DIR=\"queue/rootcheck\" \
		-I./analysisd -o $@ \
		tests/regressions/issue_0uftkhqj_rootcheck_path_hashes.c \
		analysisd/decoders/rootcheck-0uft.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-583M5XOX: recursive registry walk must not keep ~38 KB frames.
# Compile win-registry.c against the Linux WIN32 stand-in with -fstack-usage
# and require os_winreg_querykey's frame under 4 KB.
issue_583m5xox_winreg_stack: \
		tests/regressions/issue_583m5xox_winreg_stack.c \
		syscheckd/win-registry.c \
		tests/regressions/winreg_standin/windows.h
	$(CC) -g -O2 -w -fstack-usage -DCLIENT -DWIN32 -DARGV0=\"ossec-agent\" \
		-I./tests/regressions/winreg_standin -I./ -I./headers \
		-c syscheckd/win-registry.c \
		-o tests/regressions/win-registry-583.o
	@frame=$$(awk -F'\t' '/:os_winreg_querykey\t/ { print $$2; exit }' \
		tests/regressions/win-registry-583.su); \
	if [ -z "$$frame" ]; then \
		echo "FAIL: os_winreg_querykey missing from stack-usage output"; \
		exit 1; \
	fi; \
	$(CC) $(CFLAGS) -DQUERYKEY_FRAME=$$frame -o $@ \
		tests/regressions/issue_583m5xox_winreg_stack.c

# ANT-2026-SI19UF16: truncated registry subkey paths must not be opened.
issue_si19uf16_winreg_path_trunc: \
		tests/regressions/issue_si19uf16_winreg_path_trunc.c \
		syscheckd/winreg_path.c syscheckd/winreg_path.h
	$(CC) $(CFLAGS) -I./syscheckd -o $@ \
		tests/regressions/issue_si19uf16_winreg_path_trunc.c \
		syscheckd/winreg_path.c

# ANT-2026-QL3RS46Y: registry checksum temp/DB must use binary mode.
issue_ql3rs46y_winreg_ctrlz: \
		tests/regressions/issue_ql3rs46y_winreg_ctrlz.c \
		syscheckd/win-registry.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_ql3rs46y_winreg_ctrlz.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-NCIMIJXH: inotify IN_Q_OVERFLOW must schedule deferred recovery.
issue_ncimijxh_inotify_overflow: \
		tests/regressions/issue_ncimijxh_inotify_overflow.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_ncimijxh_inotify_overflow.c \
		$(BASIC_LIBS) -lz -lssl -lcrypto

# ANT-2026-ODWFEHAC: dirtb must drop watches on IN_IGNORED / overflow purge.
issue_odwfehac_dirtb_leak: \
		tests/regressions/issue_odwfehac_dirtb_leak.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_odwfehac_dirtb_leak.c \
		$(BASIC_LIBS) -lz -lssl -lcrypto

# ANT-2026-CH7FO833: Unix FIM alerts must keep paths longer than ~757 chars.
issue_ch7fo833_long_path_trunc: \
		tests/regressions/issue_ch7fo833_long_path_trunc.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_ch7fo833_long_path_trunc.c \
		$(BASIC_LIBS) -lz -lssl -lcrypto

# ANT-2026-FZNF7ML7: report_changes tmp names must not embed content hashes.
issue_fznf7ml7_diff_hash_leak: \
		tests/regressions/issue_fznf7ml7_diff_hash_leak.c \
		syscheckd/seechanges.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -I./syscheckd -o $@ \
		tests/regressions/issue_fznf7ml7_diff_hash_leak.c \
		syscheckd/seechanges.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -ldl


issue_1611_local_ip_bind: tests/regressions/issue_1611_local_ip_bind.c os_net.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_1611_local_ip_bind.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

issue_addrconfig_wildcard_bind: tests/regressions/issue_addrconfig_wildcard_bind.c os_net.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_addrconfig_wildcard_bind.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-COKWP8L0: OS_Connect frees uninitialized pointer on DNS failure
issue_cokwp8l0_connect_dns: tests/regressions/issue_cokwp8l0_connect_dns.c os_net.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_cokwp8l0_connect_dns.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

issue_1668_agent_hostname: tests/regressions/issue_1668_agent_hostname.c \
		analysisd/cleanevent.c analysisd/eventinfo.c analysisd/eventinfo_list.c \
		analysisd/accumulator.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/cleanevent.c -o analysisd/cleanevent-1668.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo.c -o analysisd/eventinfo-1668.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo_list.c -o analysisd/eventinfo_list-1668.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/accumulator.c -o analysisd/accumulator-1668.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/issue_1668_agent_hostname.c \
		analysisd/cleanevent-1668.o analysisd/eventinfo-1668.o analysisd/eventinfo_list-1668.o \
		analysisd/accumulator-1668.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

issue_1668_ossecalert_hostname: tests/regressions/issue_1668_ossecalert_hostname.c \
		analysisd/cleanevent.c analysisd/eventinfo.c analysisd/eventinfo_list.c \
		analysisd/decoders/plugins/ossecalert_decoder.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/cleanevent.c -o analysisd/cleanevent-1668oa.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo.c -o analysisd/eventinfo-1668oa.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo_list.c -o analysisd/eventinfo_list-1668oa.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/decoders/plugins/ossecalert_decoder.c \
		-o analysisd/decoders/plugins/ossecalert_decoder-1668oa.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/issue_1668_ossecalert_hostname.c \
		analysisd/cleanevent-1668oa.o analysisd/eventinfo-1668oa.o analysisd/eventinfo_list-1668oa.o \
		analysisd/decoders/plugins/ossecalert_decoder-1668oa.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

unmerge_path_traversal: tests/regressions/unmerge_path_traversal.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/unmerge_path_traversal.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# GlobalConf lives in analysisd/config.c (defines _Config Config).
# Link config.a from a current server build; do not also compile
# config/global-config.c or Read_Global is defined twice.
jsonout_default: tests/regressions/jsonout_default.c analysisd/config.c config.a shared.a
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/jsonout_default.c analysisd/config.c \
		-Wl,--start-group config.a shared.a os_regex.a os_net.a os_xml.a os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

issue_1814_control_chars: tests/regressions/issue_1814_control_chars.c analysisd/cleanevent.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -DTESTRULE -c analysisd/cleanevent.c -o analysisd/cleanevent-1814.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/issue_1814_control_chars.c \
		analysisd/cleanevent-1814.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

issue_cleanevent_date_oob: tests/regressions/issue_cleanevent_date_oob.c analysisd/cleanevent.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/cleanevent.c -o analysisd/cleanevent-8r0.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo.c -o analysisd/eventinfo-8r0.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo_list.c -o analysisd/eventinfo_list-8r0.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/issue_cleanevent_date_oob.c \
		analysisd/cleanevent-8r0.o analysisd/eventinfo-8r0.o analysisd/eventinfo_list-8r0.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

issue_1953_xml_recursion: tests/regressions/issue_1953_xml_recursion.c os_xml.a shared.a
	$(CC) $(CFLAGS) -I./os_xml -o $@ tests/regressions/issue_1953_xml_recursion.c \
		-Wl,--start-group os_xml.a shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

xml_attributes_recursion: tests/regressions/xml_attributes_recursion.c os_xml.a shared.a
	$(CC) $(CFLAGS) -I./os_xml -o $@ tests/regressions/xml_attributes_recursion.c \
		-Wl,--start-group os_xml.a shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_2100_authd_ssl: tests/regressions/issue_2100_authd_ssl.c os_auth/ssl.c shared.a
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -c os_auth/ssl.c -o os_auth/ssl-2100.o
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -o $@ tests/regressions/issue_2100_authd_ssl.c os_auth/ssl-2100.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-OEPSAER0: authd refused-connection logging must burst-limit.
issue_authd_reject_log: tests/regressions/issue_authd_reject_log.c os_auth/ssl.c shared.a
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -c os_auth/ssl.c -o os_auth/ssl-rejlog.o
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -o $@ tests/regressions/issue_authd_reject_log.c os_auth/ssl-rejlog.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

getalert_empty_filename: tests/regressions/getalert_empty_filename.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/getalert_empty_filename.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-BLIRR4BJ: skipped/malformed alerts must not parse event text as headers.
getalert_skipped_record: tests/regressions/getalert_skipped_record.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/getalert_skipped_record.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-AVE66YB6: daily report top-entry tables must not be quadratic
# in the number of distinct locations.
issue_ave66yb6_report_store: \
		tests/regressions/issue_ave66yb6_report_store.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_ave66yb6_report_store.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-M3W3LJEQ: a daily report must not leak per alert in monitord.
# report_op.c is compiled ahead of shared.a so the helper under test wins.
issue_m3w3ljeq_report_leak: \
		tests/regressions/issue_m3w3ljeq_report_leak.c \
		shared/report_op.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_m3w3ljeq_report_leak.c \
		shared/report_op.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-WI6TBPFX: address_match_key_value must NUL-terminate the CDB value.
issue_wi6tbpfx_cdb_value: \
		tests/regressions/issue_wi6tbpfx_cdb_value.c analysisd/lists_list.c cdb.a shared.a
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/lists_list.c -o analysisd/lists_list-wi6.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_wi6tbpfx_cdb_value.c \
		analysisd/lists_list-wi6.o \
		-Wl,--start-group cdb.a shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-WJND95HE: an ANSI '?' from FindFirstFile must not be expanded again.
issue_wjnd95he_win_wildcard: \
		tests/regressions/issue_wjnd95he_win_wildcard.c shared/file_op.c
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -DWIN32_WILDCARD_HOST_TEST \
		-c shared/file_op.c -o shared/file_op-wjnd.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_wjnd95he_win_wildcard.c \
		shared/file_op-wjnd.o -Wl,--gc-sections

# ANT-2026-U64THXI1: IPv6 disconnect location must survive the queue split.
issue_u64thxi1_ipv6_disconnect: \
		tests/regressions/issue_u64thxi1_ipv6_disconnect.c \
		monitord/monitor_agents.c analysisd/cleanevent.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./monitord \
		-c monitord/monitor_agents.c -o monitord/monitor_agents-u64.o
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./analysisd \
		-c analysisd/cleanevent.c -o analysisd/cleanevent-u64.o
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./analysisd \
		-c analysisd/eventinfo.c -o analysisd/eventinfo-u64.o
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./analysisd \
		-c analysisd/eventinfo_list.c -o analysisd/eventinfo_list-u64.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_u64thxi1_ipv6_disconnect.c \
		monitord/monitor_agents-u64.o analysisd/cleanevent-u64.o \
		analysisd/eventinfo-u64.o analysisd/eventinfo_list-u64.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-7ODKFI8F: a newly opened alerts file is read from the start.
issue_7odkfi8f_alert_day_read: \
		tests/regressions/issue_7odkfi8f_alert_day_read.c shared/file-queue.c shared.a
	$(CC) $(CFLAGS) -DDEFAULTDIR='"/tmp/ossec-7odkfi8f"' \
		-c shared/file-queue.c -o shared/file-queue-7odk.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_7odkfi8f_alert_day_read.c \
		shared/file-queue-7odk.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Antigravity Defect 9: WoW64 System32 paths remap to Sysnative.
issue_fim_wow64_sysnative: \
		tests/regressions/issue_fim_wow64_sysnative.c shared/win_path.c
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_fim_wow64_sysnative.c shared/win_path.c

# Antigravity Defect 8: empty registry keys are still baselined.
issue_fim_registry_empty_key: \
		tests/regressions/issue_fim_registry_empty_key.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_fim_registry_empty_key.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# Antigravity Defect 7: registry FIM emits -1 for deleted keys (Rule 597).
issue_fim_registry_delete: \
		tests/regressions/issue_fim_registry_delete.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_fim_registry_delete.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Antigravity Defect 6: periodic FIM reports deletions without realtime.
issue_fim_periodic_delete: \
		tests/regressions/issue_fim_periodic_delete.c \
		syscheckd/fim_reconcile.c syscheckd/syscheck_path.c shared.a
	$(CC) $(CFLAGS) -I./syscheckd -o $@ \
		tests/regressions/issue_fim_periodic_delete.c \
		syscheckd/fim_reconcile.c syscheckd/syscheck_path.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-DXPIRJGM: a directory that replaced a known file is scanned.
issue_dxpirjgm_realtime_dir_replace: \
		tests/regressions/issue_dxpirjgm_realtime_dir_replace.c \
		syscheckd/run_realtime.c syscheckd/syscheck_path.c shared/fim_sum_op.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./syscheckd \
		-c syscheckd/run_realtime.c -o syscheckd/run_realtime-dxp.o
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections \
		-c shared/fim_sum_op.c -o shared/fim_sum_op-dxp.o
	$(CC) $(CFLAGS) -I./syscheckd -o $@ \
		tests/regressions/issue_dxpirjgm_realtime_dir_replace.c \
		syscheckd/run_realtime-dxp.o syscheckd/syscheck_path.c shared/fim_sum_op-dxp.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-16QLZ097 / ANT-2026-A9QCNQKR: a renamed directory keeps the watch on its new path.
issue_16qlz097_realtime_rename: \
		tests/regressions/issue_16qlz097_realtime_rename.c \
		syscheckd/run_realtime.c syscheckd/syscheck_path.c syscheckd/fim_dir.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -DINOTIFY_ENABLED -I./syscheckd \
		-c syscheckd/run_realtime.c -o syscheckd/run_realtime-16q.o
	$(CC) $(CFLAGS) -DINOTIFY_ENABLED -I./syscheckd -o $@ \
		tests/regressions/issue_16qlz097_realtime_rename.c \
		syscheckd/run_realtime-16q.o syscheckd/syscheck_path.c syscheckd/fim_dir.c \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-UIZ5I46O: drop realtime paths >= PATH_MAX at enqueue time.
issue_uiz5i46o_realtime_path_len: \
		tests/regressions/issue_uiz5i46o_realtime_path_len.c \
		syscheckd/run_realtime.c syscheckd/syscheck_path.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -DINOTIFY_ENABLED -I./syscheckd \
		-c syscheckd/run_realtime.c -o syscheckd/run_realtime-uiz.o
	$(CC) $(CFLAGS) -DINOTIFY_ENABLED -I./syscheckd -o $@ \
		tests/regressions/issue_uiz5i46o_realtime_path_len.c \
		syscheckd/run_realtime-uiz.o syscheckd/syscheck_path.c \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-ZNO1MXTC: case variants of one event source share a bounded DLL cache.
issue_zno1mxtc_eventlog_dll_cache: \
		tests/regressions/issue_zno1mxtc_eventlog_dll_cache.c \
		logcollector/read_win_el.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -DWIN32_EL_HOST_TEST -I./logcollector \
		-c logcollector/read_win_el.c -o logcollector/read_win_el-zno.o
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_zno1mxtc_eventlog_dll_cache.c \
		logcollector/read_win_el-zno.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-5BG289FD: decode a certificate name before comparing it.
issue_5bg289fd_bmpstring_cn: \
		tests/regressions/issue_5bg289fd_bmpstring_cn.c \
		os_auth/check_cert.c shared.a
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -I./os_auth \
		-c os_auth/check_cert.c -o os_auth/check_cert-5bg.o
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -I./os_auth -o $@ \
		tests/regressions/issue_5bg289fd_bmpstring_cn.c \
		os_auth/check_cert-5bg.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-R3ZY7CWM: a <field> rule must not read a missing decoder table.
issue_r3zy7cwm_field_null_decoder: \
		tests/regressions/issue_r3zy7cwm_field_null_decoder.c \
		analysisd/analysisd.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./analysisd \
		-Dmain=r3z_unused_main \
		-c analysisd/analysisd.c -o analysisd/analysisd-r3z.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_r3zy7cwm_field_null_decoder.c \
		analysisd/analysisd-r3z.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# $(field) in a rule description is filled per alert. The template stays put.
rule_comment_fields: \
		tests/regressions/rule_comment_fields.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c \
		shared.a os_regex.a
	$(CC) $(CFLAGS) -c analysisd/eventinfo.c -o analysisd/eventinfo-comment.o
	$(CC) $(CFLAGS) -c analysisd/eventinfo_list.c -o analysisd/eventinfo_list-comment.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/rule_comment_fields.c \
		analysisd/eventinfo-comment.o analysisd/eventinfo_list-comment.o \
		$(BASIC_LIBS)

issue_json_log_decoder: \
		tests/regressions/issue_json_log_decoder.c \
		$(EVENTINFO_OBJS) \
		analysisd/decoders/plugins/json_decoder-live.o \
		analysisd/format/to_json.o \
		analysisd/format/json_extended.o \
		logcollector/read_json.o \
		logcollector/logr_fgets.o \
		libcJSON.a shared.a os_regex.a
	$(CC) $(CFLAGS) -I./external/cJSON -o $@ \
		tests/regressions/issue_json_log_decoder.c \
		$(EVENTINFO_OBJS) \
		analysisd/decoders/plugins/json_decoder-live.o \
		analysisd/format/to_json.o \
		analysisd/format/json_extended.o \
		logcollector/read_json.o \
		logcollector/logr_fgets.o \
		libcJSON.a \
		$(BASIC_LIBS)

# ANT-2026-YGX1KKKT: read a date-based log before its name changes.
# logcollector.c calls the rotate helpers, so this target links rotate.c too.
# No other regression target compiles logcollector.c.
issue_ygx1kkkt_dated_log_tail: \
		tests/regressions/issue_ygx1kkkt_dated_log_tail.c \
		logcollector/logcollector.c logcollector/rotate.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./logcollector \
		-c logcollector/logcollector.c -o logcollector/logcollector-ygx.o
	$(CC) $(CFLAGS) -I./logcollector \
		-c logcollector/rotate.c -o logcollector/rotate-ygx.o
	$(CC) $(CFLAGS) -I./logcollector \
		-c logcollector/logr_fgets.c -o logcollector/logr_fgets-ygx.o
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_ygx1kkkt_dated_log_tail.c \
		logcollector/logcollector-ygx.o logcollector/rotate-ygx.o logcollector/logr_fgets-ygx.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a os_net.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-NCEH7RB6: do not drop the first JSON alert after rotation.
issue_nceh7rb6_json_rotate_flag: \
		tests/regressions/issue_nceh7rb6_json_rotate_flag.c \
		os_csyslogd/json-queue.c shared.a
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/json-queue.c -o os_csyslogd/json-queue-nceh.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_nceh7rb6_json_rotate_flag.c \
		os_csyslogd/json-queue-nceh.o \
		-Wl,--start-group shared.a os_regex.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-9Q8LR4NY: do not drop a real syslog field that looks like anna.
issue_9q8lr4ny_syslog_placeholder: \
		tests/regressions/issue_9q8lr4ny_syslog_placeholder.c \
		os_csyslogd/csyslogd.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/csyslogd.c -o os_csyslogd/csyslogd-9q8.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_9q8lr4ny_syslog_placeholder.c \
		os_csyslogd/csyslogd-9q8.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a os_net.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-ID0HQX1V: csyslogd field_add_int off-by-one NUL terminator
issue_id0hqx1v_field_add_int: \
		tests/regressions/issue_id0hqx1v_field_add_int.c \
		os_csyslogd/csyslogd.c shared.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/csyslogd.c -o os_csyslogd/csyslogd-id0.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_id0hqx1v_field_add_int.c \
		os_csyslogd/csyslogd-id0.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a os_net.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-Q0UYTPGC: flatten CR/LF in a UDP syslog_output alert.
issue_q0uytpgc_udp_newline: \
		tests/regressions/issue_q0uytpgc_udp_newline.c \
		os_csyslogd/csyslog_send.c shared.a
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/csyslog_send.c -o os_csyslogd/csyslog_send-q0u.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_q0uytpgc_udp_newline.c \
		os_csyslogd/csyslog_send-q0u.o \
		-Wl,--start-group shared.a os_regex.a os_net.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-1O4BCXPR: CreatePID must not follow a symlink in var/run.
issue_1o4bcxpr_createpid: \
		tests/regressions/issue_1o4bcxpr_createpid.c shared/file_op.c shared.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -o $@ \
		tests/regressions/issue_1o4bcxpr_createpid.c shared/file_op.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-KTGCYZ58: GetAlertData must not treat event text as headers.
issue_ktgcyz58_getalert_headers: \
		tests/regressions/issue_ktgcyz58_getalert_headers.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_ktgcyz58_getalert_headers.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-35JW8GHU: forward-only day rollover + FileMon inode reopen.
issue_35jw8ghu_log_rollover: \
		tests/regressions/issue_35jw8ghu_log_rollover.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_35jw8ghu_log_rollover.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-RNCE3SO7: read_syslog must truncate over-long lines (#913 follow-up).
issue_rnce3so7_syslog_long_line: \
		tests/regressions/issue_rnce3so7_syslog_long_line.c \
		logcollector/read_syslog.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_rnce3so7_syslog_long_line.c \
		logcollector/read_syslog.c logcollector/logr_fgets.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		-Wl,--end-group -lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-H2JMYHXZ: mail subject cut must not underflow on leading '>'.
issue_h2jmyhxz_maild_subject_underflow: \
		tests/regressions/issue_h2jmyhxz_maild_subject_underflow.c \
		os_maild/mail_utils.c
	$(CC) $(CFLAGS) -I./os_maild -o $@ \
		tests/regressions/issue_h2jmyhxz_maild_subject_underflow.c \
		os_maild/mail_utils.c

# ANT-2026-3WKK50NE: OSHash must resist seed-independent Thue-Morse collisions.
issue_3wkk50ne_oshash_collisions: \
		tests/regressions/issue_3wkk50ne_oshash_collisions.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_3wkk50ne_oshash_collisions.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-8STI0Q1E: no linear integrity-DB scan on a healthy index miss.
issue_8sti0q1e_syscheck_linear_miss: \
		tests/regressions/issue_8sti0q1e_syscheck_linear_miss.c \
		analysisd/decoders/syscheck.c shared.a
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -c analysisd/decoders/syscheck.c \
		-o analysisd/decoders/syscheck-8sti.o
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST \
		-DSYSCHECK_DIR=\"queue/syscheck\" -I./analysisd -o $@ \
		tests/regressions/issue_8sti0q1e_syscheck_linear_miss.c \
		analysisd/decoders/syscheck-8sti.o \
		shared/fim_sum_op.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-6WL10QQZ: directory walks stop at MAX_DIR_DEPTH.
# Rebuild common.c with a tiny limit so a short tree can prove the cap.
issue_6wl10qqz_dir_depth: \
		tests/regressions/issue_6wl10qqz_dir_depth.c \
		rootcheck/common.c rootcheck/rk_limits.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DMAX_DIR_DEPTH=8 -I./rootcheck \
		-c rootcheck/common.c -o rootcheck/common-6wl.o
	$(CC) $(CFLAGS) -DMAX_DIR_DEPTH=8 -I./rootcheck -o $@ \
		tests/regressions/issue_6wl10qqz_dir_depth.c \
		rootcheck/common-6wl.o \
		rootcheck/rk_limits.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-TZMHDQ9M: syscheck decoder_info id must stay stable after handoff.
issue_tzmhdq9m_decoder_info_race: \
		tests/regressions/issue_tzmhdq9m_decoder_info_race.c \
		analysisd/decoders/syscheck.c shared.a
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -c analysisd/decoders/syscheck.c \
		-o analysisd/decoders/syscheck-tzmh.o
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST \
		-DSYSCHECK_DIR=\"queue/syscheck\" -I./analysisd -o $@ \
		tests/regressions/issue_tzmhdq9m_decoder_info_race.c \
		analysisd/decoders/syscheck-tzmh.o \
		shared/fim_sum_op.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-4OJPKLVK: FTS store must drop oldest keys past fts_store_size.
issue_4ojpklvk_fts_store_size: \
		tests/regressions/issue_4ojpklvk_fts_store_size.c \
		analysisd/fts.c shared.a
	$(CC) $(CFLAGS) -DTESTRULE -DOSSEC_FTS_TEST -I./analysisd \
		-c analysisd/fts.c -o analysisd/fts-4ojp.o
	$(CC) $(CFLAGS) -DTESTRULE -DOSSEC_FTS_TEST -I./analysisd -o $@ \
		tests/regressions/issue_4ojpklvk_fts_store_size.c \
		analysisd/fts-4ojp.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-MQQ5W9CU: ig-queue must drop oldest ignore records past ig_list_size.
issue_mqq5w9cu_ig_queue: \
		tests/regressions/issue_mqq5w9cu_ig_queue.c \
		analysisd/fts.c shared.a
	$(CC) $(CFLAGS) -DTESTRULE -DOSSEC_IG_TEST -I./analysisd \
		-c analysisd/fts.c -o analysisd/fts-mqq5.o
	$(CC) $(CFLAGS) -DTESTRULE -DOSSEC_IG_TEST -I./analysisd -o $@ \
		tests/regressions/issue_mqq5w9cu_ig_queue.c \
		analysisd/fts-mqq5.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-GRFZNIE0: default csyslog format needs two spaces before log text.
issue_grfznie0_csyslog_spaces: \
		tests/regressions/issue_grfznie0_csyslog_spaces.c \
		os_csyslogd/alert.c os_csyslogd/escape.c shared.a
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/alert.c -o os_csyslogd/alert-grfz.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/escape.c -o os_csyslogd/escape-grfz.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_grfznie0_csyslog_spaces.c \
		os_csyslogd/alert-grfz.o os_csyslogd/escape-grfz.o \
		-Wl,--start-group shared.a os_regex.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-DJ9EV0KP: overlong alerts.json records must still parse.
issue_dj9ev0kp_json_overlong: \
		tests/regressions/issue_dj9ev0kp_json_overlong.c \
		os_csyslogd/json-queue.c shared.a
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/json-queue.c -o os_csyslogd/json-queue-dj9.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_dj9ev0kp_json_overlong.c \
		os_csyslogd/json-queue-dj9.o \
		-Wl,--start-group shared.a os_regex.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-WIHVHVO0 / #913: embedded NUL must not stall/drop log readers.
NUL_READERS = logcollector/read_modsec_audit.c logcollector/read_audit.c \
	logcollector/read_multiline.c logcollector/read_mysql_log.c

issue_913_nul_in_log: tests/regressions/issue_913_nul_in_log.c $(NUL_READERS) \
		logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_913_nul_in_log.c $(NUL_READERS) \
		logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-K99OKMJP: journald reader must process inotify after rotation.
issue_k99okmjp_journald_rotation: \
		tests/regressions/issue_k99okmjp_journald_rotation.c \
		logcollector/read_journald.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -DHAVE_SYSTEMD -I./logcollector \
		-I./tests/regressions/stubs -o $@ \
		tests/regressions/issue_k99okmjp_journald_rotation.c \
		logcollector/read_journald.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-9HSM6MA8: ignore every piece of an over-long line until its newline.
LONG_LINE_READERS = logcollector/read_djb_multilog.c logcollector/read_mysql_log.c \
	logcollector/read_mssql_log.c logcollector/read_postgresql_log.c \
	logcollector/read_multiline_indented.c

issue_9hsm6ma8_long_line_pieces: \
		tests/regressions/issue_9hsm6ma8_long_line_pieces.c \
		$(LONG_LINE_READERS) logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_9hsm6ma8_long_line_pieces.c \
		$(LONG_LINE_READERS) logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-RER9KOY9: failed popen must not permanently disable command monitors.
issue_rer9koy9_popen_keep_command: \
		tests/regressions/issue_rer9koy9_popen_keep_command.c \
		logcollector/read_command.c logcollector/read_fullcommand.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_rer9koy9_popen_keep_command.c \
		logcollector/read_command.c logcollector/read_fullcommand.c \
		$(BASIC_LIBS) -Wl,--wrap=popen -Wl,--wrap=pclose

# ANT-2026-1YEQLYN9: journal field blobs are length-bounded, not C strings.
issue_1yeqlyn9_journald_field_bounds: \
		tests/regressions/issue_1yeqlyn9_journald_field_bounds.c \
		logcollector/read_journald.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -DHAVE_SYSTEMD -I./logcollector \
		-I./tests/regressions/stubs -o $@ \
		tests/regressions/issue_1yeqlyn9_journald_field_bounds.c \
		logcollector/read_journald.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-V1ET38CA: command monitors must not inherit the queue or open logs.
issue_v1et38ca_queue_cloexec: tests/regressions/issue_v1et38ca_queue_cloexec.c os_net.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_v1et38ca_queue_cloexec.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-7GFAZ6G7, ANT-2026-3NCANKLN: do not follow a user-controlled log link.
issue_7gfaz6g7_link_owner: tests/regressions/issue_7gfaz6g7_link_owner.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_7gfaz6g7_link_owner.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-UHNKW0CN: a tab-only line stays inside the indented record.
issue_uhnk_indent_split: \
		tests/regressions/issue_uhnk_indent_split.c \
		logcollector/read_multiline_indented.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_uhnk_indent_split.c \
		logcollector/read_multiline_indented.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-C0RC0VNH: a record that fills max_lines is sent, not rewound forever.
issue_c0rc0vnh_budget_rewind: \
		tests/regressions/issue_c0rc0vnh_budget_rewind.c \
		logcollector/read_postgresql_log.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_c0rc0vnh_budget_rewind.c \
		logcollector/read_postgresql_log.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-QC8GKSJF: modsec rewind clears skip_to_nl.
issue_qc8gksjf_modsec_skip: \
		tests/regressions/issue_qc8gksjf_modsec_skip.c \
		logcollector/read_modsec_audit.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_qc8gksjf_modsec_skip.c \
		logcollector/read_modsec_audit.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-TVEOTHXH, ANT-2026-2VJFZW9W, ANT-2026-WMYZM11A
issue_logcollector_rotation: \
		tests/regressions/issue_logcollector_rotation.c \
		logcollector/rotate.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_logcollector_rotation.c \
		logcollector/rotate.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-54AZKAI7: one file must not starve the others in a single visit.
issue_54azkai7_max_lines: \
		tests/regressions/issue_54azkai7_max_lines.c \
		logcollector/read_syslog.c logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_54azkai7_max_lines.c \
		logcollector/read_syslog.c logcollector/logr_fgets.c $(BASIC_LIBS)

# ANT-2026-9LQQ1BMS: classic OSRegex/OSMatch must match non-UTF-8 bytes.
issue_9lqq1bms_osregex_bytes: \
		tests/regressions/issue_9lqq1bms_osregex_bytes.c os_regex.a shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_9lqq1bms_osregex_bytes.c $(BASIC_LIBS)

# ANT-2026-7ME0G28I: windows1/barracuda-svf1 decoder patterns must not ReDoS.
issue_7me0g28i_decoder_redos: \
		tests/regressions/issue_7me0g28i_decoder_redos.c
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_7me0g28i_decoder_redos.c -lpcre2-8

# ANT-2026-PUND7VET: ar.conf rewrite must not follow a group-planted symlink.
# Rebuild active-response objects with a private DEFAULTDIR so the test never
# touches a real /var/ossec tree; drop the stock active-response.o from config.a.
PUND_DEFAULTDIR ?= /tmp/ossec-pund7vet-ar
issue_pund7vet_ar_conf_symlink: \
		tests/regressions/issue_pund7vet_ar_conf_symlink.c \
		analysisd/active-response.c config/active-response.c \
		config.a shared.a os_xml.a os_regex.a
	@cp -f config.a config-pund.a
	@$(AR) d config-pund.a active-response.o >/dev/null
	$(CC) $(CFLAGS) -I./analysisd -DPUND_DEFAULTDIR=\"$(PUND_DEFAULTDIR)\" \
		-DDEFAULTDIR=\"$(PUND_DEFAULTDIR)\" \
		-o $@ tests/regressions/issue_pund7vet_ar_conf_symlink.c \
		analysisd/active-response.c config/active-response.c \
		-Wl,--start-group config-pund.a shared.a os_xml.a os_regex.a os_net.a \
		-Wl,--end-group -lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-PWED0R2H: demux/shard must not soak on agent-controlled queues.
issue_pwed0r2h_demux_push_wait: \
		tests/regressions/issue_pwed0r2h_demux_push_wait.c \
		analysisd/pipeline_push_wait.h
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_pwed0r2h_demux_push_wait.c

# ANT-2026-J9QHSFRD: newline in location must not forge FTS / alert lines.
issue_j9qhsfrd_fts_location_newline: \
		tests/regressions/issue_j9qhsfrd_fts_location_newline.c \
		analysisd/cleanevent.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -DTESTRULE -c analysisd/cleanevent.c \
		-o analysisd/cleanevent-j9qh.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_j9qhsfrd_fts_location_newline.c \
		analysisd/cleanevent-j9qh.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		-Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-RBAKY685: forged locations must not take syscheck/rootcheck DB slots.
issue_rbaky685_syscheck_slot_exhaustion: \
		tests/regressions/issue_rbaky685_syscheck_slot_exhaustion.c \
		analysisd/decoders/syscheck.c analysisd/decoders/rootcheck.c shared.a
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -c analysisd/decoders/syscheck.c \
		-o analysisd/decoders/syscheck-rbaky.o
	$(CC) $(CFLAGS) -DOSSEC_ROOTCHECK_TEST \
		-DROOTCHECK_DIR=\"queue/rootcheck\" \
		-I./analysisd -c analysisd/decoders/rootcheck.c \
		-o analysisd/decoders/rootcheck-rbaky.o
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST -DOSSEC_ROOTCHECK_TEST \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-DROOTCHECK_DIR=\"queue/rootcheck\" \
		-I./analysisd -o $@ \
		tests/regressions/issue_rbaky685_syscheck_slot_exhaustion.c \
		analysisd/decoders/syscheck-rbaky.o \
		analysisd/decoders/rootcheck-rbaky.o \
		shared/fim_sum_op.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# GitHub #2508: FIM maintenance mode must not clear on an in-flight pre-end scan.
issue_2508_fim_maint_race: \
		tests/regressions/issue_2508_fim_maint_race.c \
		analysisd/decoders/syscheck.c shared/read-agents.c shared.a
	$(CC) $(CFLAGS) \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -c analysisd/decoders/syscheck.c \
		-o analysisd/decoders/syscheck-2508.o
	$(CC) $(CFLAGS) \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-c shared/read-agents.c \
		-o shared/read-agents-2508.o
	$(CC) $(CFLAGS) \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -o $@ \
		tests/regressions/issue_2508_fim_maint_race.c \
		analysisd/decoders/syscheck-2508.o \
		shared/read-agents-2508.o \
		shared/fim_sum_op.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# Issue 2538: non-regular symlink hashes must match on start and later scans.
issue_2538_symlink_hash: \
		tests/regressions/issue_2538_symlink_hash.c \
		syscheckd/fim_dir.c syscheckd/fim_hash.c syscheckd/create_db.c \
		syscheckd/run_check.c syscheckd/run_realtime.c \
		syscheckd/syscheck_path.c syscheckd/fim_reconcile.c \
		shared/fim_sum_op.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DINOTIFY_ENABLED -I./syscheckd -o $@ \
		-Wl,--wrap=SendMSG -Wl,--wrap=StartMQ \
		tests/regressions/issue_2538_symlink_hash.c \
		syscheckd/fim_dir.c syscheckd/fim_hash.c syscheckd/create_db.c \
		syscheckd/run_check.c syscheckd/run_realtime.c \
		syscheckd/syscheck_path.c syscheckd/fim_reconcile.c \
		shared/fim_sum_op.c \
		-Wl,--start-group os_crypto.a shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		-Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# POSIX syscheckd hardening (ANT-2026-KJUYCRS8, 3NCANKLN, R2NH6SUZ, 37849G6U, 01ZBFGGU).
issue_syscheckd_posix_hardening: \
		tests/regressions/issue_syscheckd_posix_hardening.c \
		syscheckd/fim_dir.c syscheckd/fim_hash.c syscheckd/create_db.c \
		syscheckd/run_check.c syscheckd/run_realtime.c \
		syscheckd/syscheck_path.c syscheckd/fim_reconcile.c \
		shared/fim_sum_op.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DINOTIFY_ENABLED -I./syscheckd -o $@ \
		-Wl,--wrap=SendMSG \
		tests/regressions/issue_syscheckd_posix_hardening.c \
		syscheckd/fim_dir.c syscheckd/fim_hash.c syscheckd/create_db.c \
		syscheckd/run_check.c syscheckd/run_realtime.c \
		syscheckd/syscheck_path.c syscheckd/fim_reconcile.c \
		shared/fim_sum_op.c \
		-Wl,--start-group os_crypto.a shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		-Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# Related Medium syscheckd fixes (ANT-2026-CLIYE9XN, QNP4ZHR3, 0OLUX565, 9W43HKFK).
issue_syscheckd_medium_related: \
		tests/regressions/issue_syscheckd_medium_related.c \
		syscheckd/seechanges.c syscheckd/fim_dir.c syscheckd/fim_hash.c \
		syscheckd/create_db.c syscheckd/run_check.c syscheckd/run_realtime.c \
		syscheckd/syscheck_path.c syscheckd/fim_reconcile.c \
		shared/fim_sum_op.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DINOTIFY_ENABLED -I./syscheckd -o $@ \
		-Wl,--wrap=SendMSG -Wl,--wrap=StartMQ \
		tests/regressions/issue_syscheckd_medium_related.c \
		syscheckd/seechanges.c syscheckd/fim_dir.c syscheckd/fim_hash.c \
		syscheckd/create_db.c syscheckd/run_check.c syscheckd/run_realtime.c \
		syscheckd/syscheck_path.c syscheckd/fim_reconcile.c \
		shared/fim_sum_op.c \
		-Wl,--start-group os_crypto.a shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		-Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# analysisd Low hardening batch (4UZC3FU2, E109DXC9, P3VJF1T3, AB8Q8UYK, PCEZVF2S, O4OQSADO, 6FDVGL5B, HYO32RRF).
issue_analysisd_low_hardening: \
		tests/regressions/issue_analysisd_low_hardening.c \
		analysisd/stats.c analysisd/fts.c analysisd/decoders/hostinfo.c \
		analysisd/dodiff.c analysisd/format/to_json.c analysisd/format/json_extended.c \
		analysisd/accumulator.c analysisd/eventinfo.c analysisd/eventinfo_list.c \
		os_crypto.a shared.a libcJSON.a
	$(CC) $(CFLAGS) -DTESTRULE -DOSSEC_IG_TEST -DFTS_QUEUE=\"queue/fts/fts-queue\" \
		-DIG_QUEUE=\"queue/fts/ig-queue\" \
		-I./analysisd -c analysisd/fts.c -o analysisd/fts-adlow.o
	$(CC) $(CFLAGS) -DOSSEC_HOSTINFO_TEST -DHOSTINFO_FILE=\"queue/fts/hostinfo\" \
		-I./analysisd -I./analysisd/decoders -c analysisd/decoders/hostinfo.c \
		-o analysisd/decoders/hostinfo-adlow.o
	$(CC) $(CFLAGS) -DDIFF_DIR=\"queue/diff\" \
		-I./analysisd -c analysisd/dodiff.c -o analysisd/dodiff-adlow.o
	$(CC) $(CFLAGS) -I./analysisd -I./external/cJSON -o $@ \
		tests/regressions/issue_analysisd_low_hardening.c \
		analysisd/stats.c analysisd/fts-adlow.o \
		analysisd/decoders/hostinfo-adlow.o analysisd/dodiff-adlow.o \
		analysisd/format/to_json.c analysisd/format/json_extended.c \
		analysisd/accumulator.c analysisd/eventinfo.c analysisd/eventinfo_list.c \
		-Wl,--start-group os_crypto.a shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# csyslogd Low hardening batch (BDT94JPF, ZADMWJJC, Y0L7KZGS, 3L4VCBLB, 9BZTQIGS, YPP5ORYD, ESVUMIBL).
issue_csyslogd_low_hardening: \
		tests/regressions/issue_csyslogd_low_hardening.c \
		os_csyslogd/csyslogd.c os_csyslogd/csyslog_send.c \
		os_csyslogd/csyslog_tls.c os_csyslogd/escape.c \
		os_csyslogd/alert.c os_csyslogd/json-queue.c \
		shared.a os_net.a libcJSON.a
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -DCSYSLOG_TLS_HANDSHAKE_SEC=1 \
		-I./os_csyslogd -I./external/cJSON -c os_csyslogd/csyslog_tls.c -o os_csyslogd/csyslog_tls-cslow.o
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -DCSYSLOG_CONNECT_TIMEOUT_SEC=1 \
		-DCSYSLOG_RETRY_MIN_ELAPSED_MS=200 -DCSYSLOG_RETRY_FACTOR=3 \
		-DCSYSLOG_RETRY_MAX_MS=5000 \
		-I./os_csyslogd -I./external/cJSON -c os_csyslogd/csyslog_send.c -o os_csyslogd/csyslog_send-cslow.o
	$(CC) $(CFLAGS) -DLIBOPENSSL_ENABLED -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_csyslogd_low_hardening.c \
		os_csyslogd/csyslogd.c os_csyslogd/csyslog_send-cslow.o \
		os_csyslogd/csyslog_tls-cslow.o os_csyslogd/escape.c \
		os_csyslogd/alert.c os_csyslogd/json-queue.c \
		-Wl,--start-group shared.a os_net.a os_regex.a os_crypto.a os_xml.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# Manager & support daemons Low hardening batch (ZXG2POO3, LSDKP724, AG6WLF3P, M98UL20X, 1SPTWHEW, 0KJ6QZN2, FEVHFLHS, SMTULW5O, AUQ62BNY, 7H490OG8, JTORBUCS, 80ZCP6U9).
issue_manager_daemons_low_hardening: \
		tests/regressions/issue_manager_daemons_low_hardening.c \
		os_maild/sendmail.c os_maild/mail_list.c os_maild/mail_utils.c os_maild/mail_gran.c \
		analysisd/cleanevent.c \
		os_dbd/alert.c \
		addagent/validate.c \
		os_execd/timeout_dup.c \
		monitord/compress_log.c \
		rootcheck/common.c \
		os_crypto.a shared.a os_net.a os_regex.a os_xml.a os_zlib.a
	$(CC) $(CFLAGS) -DMAX_CACHED_LOCATIONS=32 -I./os_dbd -c os_dbd/alert.c \
		-o os_dbd/alert-mdlow.o
	$(CC) $(CFLAGS) -DRK_MAX_ALERTS_PER_OWNER=16 -I./rootcheck -c rootcheck/common.c \
		-o rootcheck/common-mdlow.o
	$(CC) $(CFLAGS) -DZLIB_SYSTEM -I./monitord -c monitord/compress_log.c \
		-o monitord/compress_log-mdlow.o
	$(CC) $(CFLAGS) -I./os_maild -I./os_execd -I./monitord -I./rootcheck \
		-I./addagent -I./os_dbd -I./analysisd -I./external/cJSON -o $@ \
		tests/regressions/issue_manager_daemons_low_hardening.c \
		os_maild/sendmail.c os_maild/mail_list.c os_maild/mail_utils.c os_maild/mail_gran.c \
		analysisd/cleanevent.c \
		os_dbd/alert-mdlow.o os_dbd/db_op.c \
		addagent/validate.c \
		os_execd/timeout_dup.c \
		monitord/compress_log-mdlow.o \
		rootcheck/common-mdlow.o rootcheck/rk_limits.c \
		-Wl,--start-group os_crypto.a shared.a os_net.a os_regex.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-SNXGRHGA: execd must not strcmp NULL IP on incomplete AR requests.
issue_snxgrhga_execd_null_deref: \
		tests/regressions/issue_snxgrhga_execd_null_deref.c \
		os_execd/timeout_dup.c shared.a
	$(CC) $(CFLAGS) -I./os_execd -c os_execd/timeout_dup.c \
		-o os_execd/timeout_dup-snx.o
	$(CC) $(CFLAGS) -I./os_execd -o $@ \
		tests/regressions/issue_snxgrhga_execd_null_deref.c \
		os_execd/timeout_dup-snx.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-2LGOJR12: user-keyed AR dup check must compare argv[2] (user).
issue_2lgojr12_execd_user_dup: \
		tests/regressions/issue_2lgojr12_execd_user_dup.c \
		os_execd/timeout_dup.c shared.a
	$(CC) $(CFLAGS) -I./os_execd -c os_execd/timeout_dup.c \
		-o os_execd/timeout_dup-2lg.o
	$(CC) $(CFLAGS) -I./os_execd -o $@ \
		tests/regressions/issue_2lgojr12_execd_user_dup.c \
		os_execd/timeout_dup-2lg.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# GHSA-p82h-q6hf-cmc9: execq address must be one IP or host name, not a path.
issue_ghsa_p82h_execd_srcip: \
		tests/regressions/issue_ghsa_p82h_execd_srcip.c \
		os_execd/srcip.c shared.a
	$(CC) $(CFLAGS) -I./os_execd -o $@ \
		tests/regressions/issue_ghsa_p82h_execd_srcip.c \
		os_execd/srcip.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-NNT5QOZK: AR timeout check must maintain permanent blocks and longest timeout.
issue_nnt5qozk_execd_permanent_timeout: \
		tests/regressions/issue_nnt5qozk_execd_permanent_timeout.c \
		os_execd/execd.c os_execd/srcip.c os_execd/timeout_dup.c shared.a
	$(CC) $(CFLAGS) -Dmain=execd_main -c os_execd/execd.c -o os_execd/execd-nnt.o
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_nnt5qozk_execd_permanent_timeout.c \
		os_execd/execd-nnt.o \
		os_execd/exec.c os_execd/config.c os_execd/timeout_dup.c \
		os_execd/srcip.c \
		shared/string_op.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-U9RISGGM: fopen_regular must refuse FIFO/device without hanging.
issue_u9risggm_fopen_regular: tests/regressions/issue_u9risggm_fopen_regular.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_u9risggm_fopen_regular.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-KZAJSOET: hash helpers must refuse FIFO without hanging.
# ANT-2026-B5Y9PIU1: refuse non-root / group-writable rootcheck policies.
issue_b5y9piu1_policy_owner: \
		tests/regressions/issue_b5y9piu1_policy_owner.c \
		rootcheck/rk_policy_open.c shared.a
	$(CC) $(CFLAGS) -DOSSECHIDS -I./rootcheck -o $@ \
		tests/regressions/issue_b5y9piu1_policy_owner.c \
		rootcheck/rk_policy_open.c $(BASIC_LIBS)

# ANT-2026-9UQVLIX8: ifconfig interface names must be shell-quoted.
issue_9uqvlix8_ifconfig_inject: \
		tests/regressions/issue_9uqvlix8_ifconfig_inject.c \
		rootcheck/check_rc_if.c shared.a
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_9uqvlix8_ifconfig_inject.c \
		rootcheck/check_rc_if.c $(BASIC_LIBS)

# ANT-2026-CDYKRRHO: readdir paths must not be split at commas.
issue_cdykrrho_comma_dir: \
		tests/regressions/issue_cdykrrho_comma_dir.c \
		rootcheck/common.c rootcheck/rk_limits.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_cdykrrho_comma_dir.c \
		rootcheck/common.c rootcheck/rk_limits.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-W5QJUUX2: rootcheck must look entries up relative to the open
# parent DIR (fstatat/openat/fdopendir, O_NOFOLLOW/AT_SYMLINK_NOFOLLOW)
# instead of by path, so a renamed-to-symlink-ring directory cannot divert
# the walker or hang it.
issue_w5qjuux2_symlink_race: \
		tests/regressions/issue_w5qjuux2_symlink_race.c \
		rootcheck/common.c rootcheck/rk_limits.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_w5qjuux2_symlink_race.c \
		rootcheck/common.c rootcheck/rk_limits.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-AE2I21JQ: PID-scan sleep budget.
issue_ae2i21jq_pid_sleep: \
		tests/regressions/issue_ae2i21jq_pid_sleep.c \
		rootcheck/rk_pid_budget.c
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_ae2i21jq_pid_sleep.c \
		rootcheck/rk_pid_budget.c

# ANT-2026-A2E6NWZB: half-second ps stalls must spend a real time budget.
issue_a2e6nwzb_ps_budget: \
		tests/regressions/issue_a2e6nwzb_ps_budget.c \
		rootcheck/unix-process.c rootcheck/common.c rootcheck/rk_limits.c
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_a2e6nwzb_ps_budget.c \
		rootcheck/unix-process.c rootcheck/common.c rootcheck/rk_limits.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Rootcheck scan bounds: symlink lookup, directory inode set, regex match,
# netstat line parse, and one hash per inode.
issue_rootcheck_scan_bounds: \
		tests/regressions/issue_rootcheck_scan_bounds.c \
		rootcheck/common.c rootcheck/rk_limits.c
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_rootcheck_scan_bounds.c \
		rootcheck/common.c rootcheck/rk_limits.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-1HUE1BMJ: ossecalert must drain every alert in one poll.
issue_1hue1bmj_ossecalert_drain: \
		tests/regressions/issue_1hue1bmj_ossecalert_drain.c \
		logcollector/read_ossecalert.c logcollector/ossecalert_field.c \
		logcollector/logr_fgets.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_1hue1bmj_ossecalert_drain.c \
		logcollector/read_ossecalert.c logcollector/ossecalert_field.c \
		logcollector/logr_fgets.c $(BASIC_LIBS)

issue_kzajsoet_syscheck_fifo: tests/regressions/issue_kzajsoet_syscheck_fifo.c \
		shared.a os_crypto.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_kzajsoet_syscheck_fifo.c \
		-Wl,--start-group shared.a os_crypto.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz


# ANT-2026-X2IU8BSU: batch commit must promote held DONOTGROUP marks, not wipe them.
issue_x2iu8bsu_maild_donotgroup: \
		tests/regressions/issue_x2iu8bsu_maild_donotgroup.c \
		os_maild/mail_gran.c shared.a
	$(CC) $(CFLAGS) -I./os_maild -o $@ \
		tests/regressions/issue_x2iu8bsu_maild_donotgroup.c \
		os_maild/mail_gran.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-CZG2BRKO: split grouped mail by per-alert FULL_FORMAT recipient set.
issue_czg2brko_maild_gran_split: \
		tests/regressions/issue_czg2brko_maild_gran_split.c \
		os_maild/mail_list.c shared.a
	$(CC) $(CFLAGS) -I./os_maild -o $@ \
		tests/regressions/issue_czg2brko_maild_gran_split.c \
		os_maild/mail_list.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-RXKNZJ1N: SMTP / sendmail body must escape leading dots (RFC 5321).
issue_rxknzj1n_smtp_dot_escape: \
		tests/regressions/issue_rxknzj1n_smtp_dot_escape.c \
		os_maild/mail_utils.c
	$(CC) $(CFLAGS) -I./os_maild -o $@ \
		tests/regressions/issue_rxknzj1n_smtp_dot_escape.c \
		os_maild/mail_utils.c

# ANT-2026-SINT56KO: ossec-dbd must escape alertid (and tld/srcgeoip) for INSERT.
issue_sint56ko_dbd_alertid_sqli: \
		tests/regressions/issue_sint56ko_dbd_alertid_sqli.c \
		os_dbd/alert.c os_dbd/db_op.c shared.a
	$(CC) $(CFLAGS) -I./os_dbd -c os_dbd/alert.c -o os_dbd/alert-sint.o
	$(CC) $(CFLAGS) -I./os_dbd -c os_dbd/db_op.c -o os_dbd/db_op-sint.o
	$(CC) $(CFLAGS) -I./os_dbd -o $@ \
		tests/regressions/issue_sint56ko_dbd_alertid_sqli.c \
		os_dbd/alert-sint.o os_dbd/db_op-sint.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-RXUWSL9Z / ANT-2026-YDO8C31X: default/Splunk/CEF field escaping for csyslogd.
issue_rxuwsl9z_csyslog_escape: \
		tests/regressions/issue_rxuwsl9z_csyslog_escape.c \
		os_csyslogd/escape.c os_csyslogd/alert.c os_csyslogd/csyslogd.c shared.a libcJSON.a
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/escape.c -o os_csyslogd/escape-rxu.o
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/alert.c -o os_csyslogd/alert-rxu.o
	$(CC) $(CFLAGS) -ffunction-sections -fdata-sections -I./os_csyslogd -I./external/cJSON \
		-c os_csyslogd/csyslogd.c -o os_csyslogd/csyslogd-rxu.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -o $@ \
		tests/regressions/issue_rxuwsl9z_csyslog_escape.c \
		os_csyslogd/escape-rxu.o os_csyslogd/alert-rxu.o os_csyslogd/csyslogd-rxu.o \
		-Wl,--gc-sections \
		-Wl,--start-group shared.a os_regex.a os_net.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-ZO60J6E9: authd.pass blank line must not disable password check.
issue_zo60j6e9_authd_pass: \
		tests/regressions/issue_zo60j6e9_authd_pass.c \
		os_auth/auth_pass.c shared.a
	$(CC) $(CFLAGS) -I./os_auth -c os_auth/auth_pass.c -o os_auth/auth_pass-zo60.o
	$(CC) $(CFLAGS) -I./os_auth -o $@ \
		tests/regressions/issue_zo60j6e9_authd_pass.c \
		os_auth/auth_pass-zo60.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-5T5QGO1D: OS_AddNewAgent refuses at OS_ReadKeys fatal threshold.
# Small MAX_AGENTS keeps the fixture tiny; AUTH_FILE + wrap isChroot mimic authd.
issue_5t5qgo1d_authd_agent_limit: \
		tests/regressions/issue_5t5qgo1d_authd_agent_limit.c \
		addagent/validate.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DMAX_AGENTS=8 -DAUTH_FILE=\"client.keys\" \
		-c addagent/validate.c -o addagent/validate-5t5q.o
	$(CC) $(CFLAGS) -DMAX_AGENTS=8 -DAUTH_FILE=\"client.keys\" -o $@ \
		tests/regressions/issue_5t5qgo1d_authd_agent_limit.c \
		addagent/validate-5t5q.o \
		-Wl,--wrap=isChroot \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a \
		os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-MYQZ0ORG: finish_event frees unless EF_LIST_RETAINED.
issue_myqz0org_ossec_alert_leak: \
		tests/regressions/issue_myqz0org_ossec_alert_leak.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo.c \
		-o analysisd/eventinfo-myqz.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/eventinfo_list.c \
		-o analysisd/eventinfo_list-myqz.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_myqz0org_ossec_alert_leak.c \
		analysisd/eventinfo-myqz.o analysisd/eventinfo_list-myqz.o \
		-Wl,--wrap=free \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-2D3XMA3W: *_FP setters free prior heap value on overwrite.
issue_2d3xma3w_decoder_field_leak: \
		tests/regressions/issue_2d3xma3w_decoder_field_leak.c \
		analysisd/decoders/decoder.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/decoders/decoder.c \
		-o analysisd/decoders/decoder-2d3.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_2d3xma3w_decoder_field_leak.c \
		analysisd/decoders/decoder-2d3.o \
		-Wl,--wrap=free \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

checksum_short_message: tests/regressions/checksum_short_message.c os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-checksum.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_op.c -o os_crypto/blowfish/bf_op-checksum.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_enc.c -o os_crypto/blowfish/bf_enc-checksum.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_skey.c -o os_crypto/blowfish/bf_skey-checksum.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5.c -o os_crypto/md5/md5-checksum.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5_op.c -o os_crypto/md5/md5_op-checksum.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/checksum_short_message.c \
		os_crypto/shared/msgs-checksum.o \
		os_crypto/blowfish/bf_op-checksum.o \
		os_crypto/blowfish/bf_enc-checksum.o \
		os_crypto/blowfish/bf_skey-checksum.o \
		os_crypto/md5/md5-checksum.o \
		os_crypto/md5/md5_op-checksum.o \
		-lpthread

# Same crypto objects as checksum_short_message (empty/oversized body → 1405).
issue_empty_ciphertext: tests/regressions/issue_empty_ciphertext.c os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-empty.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_op.c -o os_crypto/blowfish/bf_op-empty.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_enc.c -o os_crypto/blowfish/bf_enc-empty.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_skey.c -o os_crypto/blowfish/bf_skey-empty.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5.c -o os_crypto/md5/md5-empty.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5_op.c -o os_crypto/md5/md5_op-empty.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_empty_ciphertext.c \
		os_crypto/shared/msgs-empty.o \
		os_crypto/blowfish/bf_op-empty.o \
		os_crypto/blowfish/bf_enc-empty.o \
		os_crypto/blowfish/bf_skey-empty.o \
		os_crypto/md5/md5-empty.o \
		os_crypto/md5/md5_op-empty.o \
		-lpthread

# ANT-2026-739QMECR: ReadSecMSG uncompress limit must use remaining buffer room.
# Stubs BF/AES/zlib in the test; only msgs.o is needed from crypto.
issue_739qmecr_readsecmsg_uncompress: \
		tests/regressions/issue_739qmecr_readsecmsg_uncompress.c \
		os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-739q.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_739qmecr_readsecmsg_uncompress.c \
		os_crypto/shared/msgs-739q.o \
		-lpthread


# ANT-2026-2NLM3GPL: ReadSecMSG must not store crypto_method until auth.
# Stubs BF/AES/zlib in the test; only msgs.o is needed from crypto.
issue_2nlm3gpl_crypto_method_auth: \
		tests/regressions/issue_2nlm3gpl_crypto_method_auth.c \
		os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-2nlm.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_2nlm3gpl_crypto_method_auth.c \
		os_crypto/shared/msgs-2nlm.o \
		-lpthread

# The manager refuses its own message sent back to it as an agent's.
# The test includes msgs.c as the manager builds it and stubs BF/AES/zlib.
issue_reflected_manager_msg: \
		tests/regressions/issue_reflected_manager_msg.c \
		os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_reflected_manager_msg.c \
		-lpthread

# Same crypto objects again (Blowfish body that is not whole blocks -> 1405).
issue_bf_partial_block: tests/regressions/issue_bf_partial_block.c os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-bfpart.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_op.c -o os_crypto/blowfish/bf_op-bfpart.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_enc.c -o os_crypto/blowfish/bf_enc-bfpart.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_skey.c -o os_crypto/blowfish/bf_skey-bfpart.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5.c -o os_crypto/md5/md5-bfpart.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5_op.c -o os_crypto/md5/md5_op-bfpart.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_bf_partial_block.c \
		os_crypto/shared/msgs-bfpart.o \
		os_crypto/blowfish/bf_op-bfpart.o \
		os_crypto/blowfish/bf_enc-bfpart.o \
		os_crypto/blowfish/bf_skey-bfpart.o \
		os_crypto/md5/md5-bfpart.o \
		os_crypto/md5/md5_op-bfpart.o \
		-lpthread

# ReadSecMSG must parse only the bytes the AES decryption produced.
# Stubs BF/AES/zlib in the test; only msgs.o is needed from crypto.
issue_aes_stale_cleartext: \
		tests/regressions/issue_aes_stale_cleartext.c \
		os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-aesstale.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_aes_stale_cleartext.c \
		os_crypto/shared/msgs-aesstale.o \
		-lpthread

# ReadSecMSG must reject compressed (< 53) and old-format (< 49) short frames
# before advancing past the NUL terminator into residual buffer bytes.
issue_readsecmsg_short_frame: \
		tests/regressions/issue_readsecmsg_short_frame.c \
		os_crypto/shared/msgs.c \
		os_crypto/blowfish/bf_op.c \
		os_crypto/blowfish/bf_enc.c \
		os_crypto/blowfish/bf_skey.c \
		os_crypto/md5/md5.c \
		os_crypto/md5/md5_op.c \
		os_zlib/os_zlib.c
	$(CC) $(CFLAGS) -c os_crypto/shared/msgs.c -o os_crypto/shared/msgs-shortframe.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_op.c -o os_crypto/blowfish/bf_op-shortframe.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_enc.c -o os_crypto/blowfish/bf_enc-shortframe.o
	$(CC) $(CFLAGS) -Wno-implicit-fallthrough -I./os_crypto/blowfish -c os_crypto/blowfish/bf_skey.c -o os_crypto/blowfish/bf_skey-shortframe.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5.c -o os_crypto/md5/md5-shortframe.o
	$(CC) $(CFLAGS) -I./os_crypto/md5 -c os_crypto/md5/md5_op.c -o os_crypto/md5/md5_op-shortframe.o
	$(CC) $(CFLAGS) -I./os_zlib -c os_zlib/os_zlib.c -o os_zlib/os_zlib-shortframe.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_readsecmsg_short_frame.c \
		os_crypto/shared/msgs-shortframe.o \
		os_crypto/blowfish/bf_op-shortframe.o \
		os_crypto/blowfish/bf_enc-shortframe.o \
		os_crypto/blowfish/bf_skey-shortframe.o \
		os_crypto/md5/md5-shortframe.o \
		os_crypto/md5/md5_op-shortframe.o \
		os_zlib/os_zlib-shortframe.o \
		-lz -lpthread

# An agent stores every receive counter it accepts: it has no shutdown store.
# The test includes msgs.c as the agent builds it and stubs BF/AES/zlib.
issue_agent_recv_counter_store: \
		tests/regressions/issue_agent_recv_counter_store.c \
		os_crypto/shared/msgs.c
	$(CC) $(CFLAGS) -DCLIENT -o $@ tests/regressions/issue_agent_recv_counter_store.c \
		-lpthread

# A key added in the second of the last read of client.keys is noticed.
# KEYS_FILE is relative: the test works in a directory of its own.
issue_keys_same_second: \
		tests/regressions/issue_keys_same_second.c \
		os_crypto/shared/keys.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DKEYS_FILE=\"client.keys\" \
		-c os_crypto/shared/keys.c -o os_crypto/shared/keys-kss.o
	$(CC) $(CFLAGS) -DKEYS_FILE=\"client.keys\" -o $@ \
		tests/regressions/issue_keys_same_second.c \
		os_crypto/shared/keys-kss.o \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a \
		os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# SonicWall plugin decoder run with a regex_matching installed as the thread
# match, the way a decode worker calls it (decoder_regex_substrings lives in
# decoder-live.o; decoders_list-live.o and analysisd/config.c satisfy its links).
sonicwall_thread_match: tests/regressions/sonicwall_thread_match.c \
		analysisd/decoders/plugins/sonicwall_decoder-live.o analysisd/decoders/decoder-live.o \
		analysisd/decoders/decoders_list-live.o analysisd/config.c config.a shared.a
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/sonicwall_thread_match.c \
		analysisd/decoders/plugins/sonicwall_decoder-live.o analysisd/decoders/decoder-live.o \
		analysisd/decoders/decoders_list-live.o analysisd/config.c \
		-Wl,--start-group config.a shared.a os_regex.a os_net.a os_xml.a os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lcrypto -lz

issue_sid_list_noisy_agent: tests/regressions/issue_sid_list_noisy_agent.c $(EVENTINFO_OBJS) analysisd/rules_list-live.o shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_sid_list_noisy_agent.c $(EVENTINFO_OBJS) analysisd/rules_list-live.o $(BASIC_LIBS)


win_network_path: tests/regressions/win_network_path.c shared/win_path.c
	$(CC) $(CFLAGS) -o $@ tests/regressions/win_network_path.c shared/win_path.c

issue_win_execd_cmd_injection: tests/regressions/issue_win_execd_cmd_injection.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_win_execd_cmd_injection.c $(BASIC_LIBS)

# The Windows agent must lift timed active responses while the server is
# silent: receiver-win.c, built against the Linux WIN32 stand-in, has to run
# the timeout list on every pass of its loop.
issue_win_timeout_server_blocked: \
		tests/regressions/issue_win_timeout_server_blocked.c \
		client-agent/receiver-win.c \
		tests/regressions/winreg_standin/windows.h
	$(CC) -g -O2 -w -DCLIENT -DWIN32 -DARGV0=\"ossec-agent\" \
		-I./tests/regressions/winreg_standin -I./ -I./headers -o $@ \
		tests/regressions/issue_win_timeout_server_blocked.c \
		client-agent/receiver-win.c

issue_logs_symlink_nofollow: tests/regressions/issue_logs_symlink_nofollow.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_logs_symlink_nofollow.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_ar_location_injection: tests/regressions/issue_ar_location_injection.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_ar_location_injection.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_ads_stream_overflow: tests/regressions/issue_ads_stream_overflow.c rootcheck/win-common.c
	$(CC) $(CFLAGS) -I./rootcheck -o $@ tests/regressions/issue_ads_stream_overflow.c \
		rootcheck/win-common.c

issue_win_parent_folder: tests/regressions/issue_win_parent_folder.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_win_parent_folder.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# A pushed file name must stay one path component of shared/ on Windows too.
issue_win_push_name_traversal: tests/regressions/issue_win_push_name_traversal.c shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_win_push_name_traversal.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_syscheck_prefix_sum_size: tests/regressions/issue_syscheck_prefix_sum_size.c \
		analysisd/decoders/syscheck_db_entry.h headers/defs.h
	$(CC) $(CFLAGS) -I./analysisd -o $@ tests/regressions/issue_syscheck_prefix_sum_size.c

# extract_token must copy the MD5 field into caller-owned storage.
issue_syscheck_extract_token: \
		tests/regressions/issue_syscheck_extract_token.c \
		analysisd/decoders/syscheck.c shared.a
	$(CC) $(CFLAGS) -O0 -fno-inline -DOSSEC_SYSCHECK_TEST -DSQLITE_ENABLED \
		-DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -c analysisd/decoders/syscheck.c \
		-o analysisd/decoders/syscheck-extract.o
	$(CC) $(CFLAGS) -O0 -fno-inline -DOSSEC_SYSCHECK_TEST -DSQLITE_ENABLED \
		-DSYSCHECK_DIR=\"queue/syscheck\" -I./analysisd -o $@ \
		tests/regressions/issue_syscheck_extract_token.c \
		analysisd/decoders/syscheck-extract.o \
		shared/fim_sum_op.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto -lsqlite3

issue_bind_unix_chmod_race: tests/regressions/issue_bind_unix_chmod_race.c os_net.a shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_bind_unix_chmod_race.c \
		-Wl,--wrap=bind \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# OS_BackupAgentInfo must link into the directory it made, not through a
# symlink swapped into backup/agents. DEFAULTDIR="." so the harness can chdir.
issue_backup_agent_dir_swap: \
		tests/regressions/issue_backup_agent_dir_swap.c \
		addagent/validate.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -DAUTH_FILE=\"client.keys\" \
		-c addagent/validate.c -o addagent/validate-bkswap.o
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_backup_agent_dir_swap.c \
		addagent/validate-bkswap.o \
		-Wl,--wrap=mkdir \
		-Wl,--start-group shared.a os_regex.a os_crypto.a os_net.a os_xml.a os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

issue_read_dir_path_overflow: tests/regressions/issue_read_dir_path_overflow.c \
		syscheckd/syscheck_path.c
	$(CC) $(CFLAGS) -I./syscheckd -o $@ tests/regressions/issue_read_dir_path_overflow.c \
		syscheckd/syscheck_path.c

issue_ossecalert_field_injection: tests/regressions/issue_ossecalert_field_injection.c \
		logcollector/ossecalert_field.c
	$(CC) $(CFLAGS) -I./logcollector -o $@ tests/regressions/issue_ossecalert_field_injection.c \
		logcollector/ossecalert_field.c

# ANT-2026-3VN001L2: prefilter_cmd retired (no popen sink).
issue_3vn001l2_prefilter_retire: \
		tests/regressions/issue_3vn001l2_prefilter_retire.c \
		os_crypto/md5_sha1/md5_sha1_op.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_3vn001l2_prefilter_retire.c \
		-Wl,--start-group shared.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-96VSXF8B: refuse symlink / non-root report_changes store.
# DEFAULTDIR="." so the harness can chdir into a temp tree for queue/diff.
issue_96vsxf8b_diff_store_symlink: \
		tests/regressions/issue_96vsxf8b_diff_store_symlink.c \
		syscheckd/seechanges.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -I./syscheckd -o $@ \
		tests/regressions/issue_96vsxf8b_diff_store_symlink.c \
		syscheckd/seechanges.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-2138NB95: report_changes snapshots must not follow symlinks.
issue_2138nb95_report_changes_symlink: \
		tests/regressions/issue_2138nb95_report_changes_symlink.c \
		syscheckd/seechanges.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -I./syscheckd -o $@ \
		tests/regressions/issue_2138nb95_report_changes_symlink.c \
		syscheckd/seechanges.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-J8XF7LCX: whole-file reads stop at a byte cap.
issue_j8xf7lcx_file_max_size: \
		tests/regressions/issue_j8xf7lcx_file_max_size.c \
		syscheckd/seechanges.c syscheckd/fim_hash.c syscheckd/fim_dir.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -I./syscheckd -o $@ \
		tests/regressions/issue_j8xf7lcx_file_max_size.c \
		syscheckd/seechanges.c syscheckd/fim_hash.c syscheckd/fim_dir.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-4T9F7XIQ: one snapshot per file, and a cap on the diff store.
issue_4t9f7xiq_diff_store: \
		tests/regressions/issue_4t9f7xiq_diff_store.c \
		syscheckd/seechanges.c shared.a os_crypto.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -I./syscheckd -o $@ \
		tests/regressions/issue_4t9f7xiq_diff_store.c \
		syscheckd/seechanges.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-MBH20U16: directory entries are looked up on the opened directory.
issue_mbh20u16_dirfd_walk: \
		tests/regressions/issue_mbh20u16_dirfd_walk.c \
		syscheckd/fim_dir.c
	$(CC) $(CFLAGS) -I./syscheckd -o $@ \
		tests/regressions/issue_mbh20u16_dirfd_walk.c \
		syscheckd/fim_dir.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread

# ANT-2026-S3EU4A19: is_valid_crawler must not block on DNS.
issue_s3eu4a19_crawler_dns: \
		tests/regressions/issue_s3eu4a19_crawler_dns.c \
		analysisd/compiled_rules/generic_samples.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_s3eu4a19_crawler_dns.c \
		analysisd/compiled_rules/generic_samples.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_rootcheck_json_empty_name: tests/regressions/issue_rootcheck_json_empty_name.c \
		analysisd/format/json_extended.c libcJSON.a shared.a
	$(CC) $(CFLAGS) -I./analysisd -I./external/cJSON -o $@ \
		tests/regressions/issue_rootcheck_json_empty_name.c \
		analysisd/format/json_extended.c \
		-Wl,--start-group shared.a os_regex.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-C186EP5N: nodiff_size must be per <nodiff> node (like ign_size).
# Compile syscheck-config.c into the binary so the harness does not depend on
# a stale config.a member; pull the rest of config via config.a.
# (syscheck_remote_cmd.c removed with prefilter_cmd retirement, ANT-2026-3VN001L2.)
issue_c186ep5n_nodiff_size: \
		tests/regressions/issue_c186ep5n_nodiff_size.c \
		config/syscheck-config.c shared.a
	$(CC) $(CFLAGS) -I./config -o $@ \
		tests/regressions/issue_c186ep5n_nodiff_size.c \
		config/syscheck-config.c \
		-Wl,--start-group shared.a os_regex.a os_xml.a os_net.a config.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-9KNXMD94: one wildcard location cannot add unbounded files.
issue_9knxmd94_wildcard_cap: \
		tests/regressions/issue_9knxmd94_wildcard_cap.c \
		config/localfile-config.c shared.a
	$(CC) $(CFLAGS) -I./config -o $@ \
		tests/regressions/issue_9knxmd94_wildcard_cap.c \
		config/localfile-config.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-AIQ4HKMV: multiple wildcard locations in a localfile block.
issue_localfile_multi_wildcard: \
		tests/regressions/issue_localfile_multi_wildcard.c \
		config/localfile-config.c shared.a
	$(CC) $(CFLAGS) -I./config -o $@ \
		tests/regressions/issue_localfile_multi_wildcard.c \
		config/localfile-config.c \
		-Wl,--start-group shared.a os_regex.a os_xml.a os_net.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-XGBEMX7H: keep file names matched by a wildcard literal on Unix.
issue_xgbemx7h_glob_percent: \
		tests/regressions/issue_xgbemx7h_glob_percent.c \
		config/localfile-config.c shared.a
	$(CC) $(CFLAGS) -I./config -o $@ \
		tests/regressions/issue_xgbemx7h_glob_percent.c \
		config/localfile-config.c \
		-Wl,--start-group shared.a os_regex.a os_xml.a os_net.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# ANT-2026-19CUFHNS: comma in nmap service version does not drop subsequent ports.
issue_nmapg_version_comma: \
		tests/regressions/issue_nmapg_version_comma.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_nmapg_version_comma.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# snort-full: accept MM/DD/YY- timestamps from Snort -y / show_year (mari0d).
issue_snortfull_year_timestamp: \
		tests/regressions/issue_snortfull_year_timestamp.c \
		logcollector/read_snortfull.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_snortfull_year_timestamp.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-ZETCRC9N: keep modsec-audit transaction id bound across cache overflow.
issue_zetcrc9n_modsec_overflow: \
		tests/regressions/issue_zetcrc9n_modsec_overflow.c shared.a
	$(CC) $(CFLAGS) -I./logcollector -o $@ \
		tests/regressions/issue_zetcrc9n_modsec_overflow.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-C82AB02V: MySQL location.id must not be a 16-bit counter.
issue_c82ab02v_location_id: tests/regressions/issue_c82ab02v_location_id.c
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_c82ab02v_location_id.c

# ANT-2026-SEE999RQ: a long srcip/dstip must not drop the SQL closing quote.
issue_see999rq_srcip_quote: \
		tests/regressions/issue_see999rq_srcip_quote.c \
		os_dbd/alert.c os_dbd/db_op.c shared.a
	$(CC) $(CFLAGS) -I./os_dbd -c os_dbd/alert.c -o os_dbd/alert-see.o
	$(CC) $(CFLAGS) -I./os_dbd -c os_dbd/db_op.c -o os_dbd/db_op-see.o
	$(CC) $(CFLAGS) -I./os_dbd -o $@ \
		tests/regressions/issue_see999rq_srcip_quote.c \
		os_dbd/alert-see.o os_dbd/db_op-see.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-PTTDW7PW: two spellings of one IPv6 address are one block.
issue_pttdw7pw_ipv6_case: \
		tests/regressions/issue_pttdw7pw_ipv6_case.c \
		os_execd/execd.c os_execd/srcip.c shared.a
	$(CC) $(CFLAGS) -Dmain=execd_main -c os_execd/execd.c -o os_execd/execd-ptt.o
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_pttdw7pw_ipv6_case.c \
		os_execd/execd-ptt.o \
		os_execd/exec.c os_execd/config.c os_execd/timeout_dup.c \
		os_execd/srcip.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-Z12L5BYR: an escaped space in a filename stays one argument.
# string_op.c is compiled ahead of shared.a so the helper under test wins.
issue_z12l5byr_filename_split: \
		tests/regressions/issue_z12l5byr_filename_split.c \
		shared/string_op.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_z12l5byr_filename_split.c \
		shared/string_op.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-8WBHQ0QF: a timed-out block stays listed until its delete exits.
issue_8wbhq0qf_timeout_readd: \
		tests/regressions/issue_8wbhq0qf_timeout_readd.c \
		os_execd/execd.c os_execd/srcip.c os_execd/timeout_dup.c shared.a
	$(CC) $(CFLAGS) -Dmain=execd_main -c os_execd/execd.c -o os_execd/execd-8wb.o
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_8wbhq0qf_timeout_readd.c \
		os_execd/execd-8wb.o \
		os_execd/exec.c os_execd/config.c os_execd/timeout_dup.c \
		os_execd/srcip.c \
		shared/string_op.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-FR6DKH31: SMTP sockets must not wait forever on a silent relay.
issue_fr6dkh31_smtp_timeout: \
		tests/regressions/issue_fr6dkh31_smtp_timeout.c \
		os_net/os_net.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_fr6dkh31_smtp_timeout.c \
		os_net/os_net.c \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-5Z4OX04E: ossec-dbd must not follow an agent-info symlink.
# KEYS_FILE and AGENTINFO_DIR point at the harness tree.
issue_5z4ox04e_agent_info_symlink: \
		tests/regressions/issue_5z4ox04e_agent_info_symlink.c \
		os_dbd/agent.c os_dbd/db_op.c shared.a
	$(CC) $(CFLAGS) -I./os_dbd \
		-DKEYS_FILE=\"/tmp/ossec-5z4ox04e/client.keys\" \
		-DAGENTINFO_DIR=\"/tmp/ossec-5z4ox04e/agent-info\" \
		-c os_dbd/agent.c -o os_dbd/agent-5z4.o
	$(CC) $(CFLAGS) -I./os_dbd -c os_dbd/db_op.c -o os_dbd/db_op-5z4.o
	$(CC) $(CFLAGS) -I./os_dbd \
		-DKEYS_FILE=\"/tmp/ossec-5z4ox04e/client.keys\" \
		-DAGENTINFO_DIR=\"/tmp/ossec-5z4ox04e/agent-info\" \
		-o $@ \
		tests/regressions/issue_5z4ox04e_agent_info_symlink.c \
		os_dbd/agent-5z4.o os_dbd/db_op-5z4.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# ANT-2026-AJJELLSQ: delete_syscheck/delete_rootcheck must not follow a
# symlink (or hard link) when emptying an agent database. Compile
# read-agents.c here so SYSCHECK_DIR/ROOTCHECK_DIR point at the harness
# tree instead of the installed /queue paths.
issue_ajjellsq_db_symlink: \
		tests/regressions/issue_ajjellsq_db_symlink.c \
		shared/read-agents.c shared.a
	$(CC) $(CFLAGS) \
		-DSYSCHECK_DIR=\"/tmp/ossec-ajjellsq/syscheck\" \
		-DROOTCHECK_DIR=\"/tmp/ossec-ajjellsq/rootcheck\" \
		-o $@ \
		tests/regressions/issue_ajjellsq_db_symlink.c \
		shared/read-agents.c \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_crypto.a libcJSON.a os_zlib.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# Build the reader without FORTIFY so a wrapped strncpy() stays a
# call to strncpy. With _FORTIFY_SOURCE the call becomes
# __strncpy_chk and the regression's length check never runs.
multiline_underflow: tests/regressions/multiline_underflow.c logcollector/read_multiline.c \
		logcollector/logr_fgets.c
	$(CC) $(CFLAGS) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 -fno-builtin-strncpy \
		-I./logcollector -c logcollector/read_multiline.c -o logcollector/read_multiline-underflow.o
	$(CC) $(CFLAGS) -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0 \
		-I./logcollector -c logcollector/logr_fgets.c -o logcollector/logr_fgets-underflow.o
	$(CC) $(CFLAGS) -I./logcollector -o $@ tests/regressions/multiline_underflow.c \
		logcollector/read_multiline-underflow.o logcollector/logr_fgets-underflow.o

addagent/validate.o: addagent/validate.c
	$(CC) $(CFLAGS) -c addagent/validate.c -o $@

# ANT-2026-1HV0RN3K: one source's composite alert must not end another source's search.
issue_matched_other_source: tests/regressions/issue_matched_other_source.c $(CORRELATION_OBJS) shared.a
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_matched_other_source.c $(CORRELATION_OBJS) $(BASIC_LIBS)

# ANT-2026-0KJTBXY2: OS_MarkGroup must link an if_matched_group list once per rule.
issue_markgroup_dup_link: \
		tests/regressions/issue_markgroup_dup_link.c \
		analysisd/rules_list.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_markgroup_dup_link.c \
		analysisd/rules_list.c $(BASIC_LIBS)

# ANT-2026-BIH8ZIJW: custom_alert_output must not re-expand tokens inside event values.
issue_custom_alert_token_reexpand: \
		tests/regressions/issue_custom_alert_token_reexpand.c \
		analysisd/alerts/log.c shared.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_custom_alert_token_reexpand.c \
		analysisd/alerts/log.c $(BASIC_LIBS)

# ANT-2026-8HZWLW94: an empty line in event text must not end an alerts.log record.
issue_alerts_log_blank_line: \
		tests/regressions/issue_alerts_log_blank_line.c \
		analysisd/alerts/log.c analysisd/cleanevent.c shared.a
	$(CC) $(CFLAGS) -I./analysisd -I./analysisd/alerts -c analysisd/alerts/log.c \
		-o analysisd/alerts/log-blankline.o
	$(CC) $(CFLAGS) -I./analysisd -DTESTRULE -c analysisd/cleanevent.c \
		-o analysisd/cleanevent-blankline.o
	$(CC) $(CFLAGS) -I./analysisd -I./analysisd/alerts -o $@ \
		tests/regressions/issue_alerts_log_blank_line.c \
		analysisd/alerts/log-blankline.o analysisd/cleanevent-blankline.o \
		-Wl,--start-group shared.a os_regex.a os_net.a os_xml.a os_zlib.a \
		-Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lz -lssl -lcrypto

# ANT-2026-IRKCOHVH: rootcheck events use a per-agent index and bounded database.
issue_rootcheck_db_index: \
		tests/regressions/issue_rootcheck_db_index.c \
		analysisd/decoders/rootcheck.c shared.a
	$(CC) $(CFLAGS) -DRK_DB_MAX_SIZE=262144 \
		-DROOTCHECK_DIR=\"queue/rootcheck\" \
		-I./analysisd -c analysisd/decoders/rootcheck.c \
		-o analysisd/decoders/rootcheck-dbidx.o
	$(CC) $(CFLAGS) -DRK_DB_MAX_SIZE=262144 \
		-I./analysisd -o $@ \
		tests/regressions/issue_rootcheck_db_index.c \
		analysisd/decoders/rootcheck-dbidx.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Windows FIM: Unicode filenames (best-fit aliases and non-ACP chars) must not
# collide or be silently skipped in scheduled scans, realtime, or reconcile.
WINFIM_CFLAGS = -DCLIENT -DWIN32 -DWINFIM_STANDIN_INTERCEPT \
		-I./tests/regressions/winfim_standin -I./syscheckd -I./headers -I./ \
		-Wall -Wextra -DARGV0=\"ossec-syscheckd\"
issue_win_fim_unicode_paths: \
		tests/regressions/issue_win_fim_unicode_paths.c \
		syscheckd/create_db.c syscheckd/run_realtime.c \
		syscheckd/fim_dir.c syscheckd/fim_hash.c \
		syscheckd/fim_reconcile.c syscheckd/run_check.c \
		syscheckd/syscheck_path.c shared/win_path.c \
		shared.a os_crypto.a os_regex.a
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/create_db.c -o syscheckd/create_db-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/run_realtime.c -o syscheckd/run_realtime-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/fim_dir.c -o syscheckd/fim_dir-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/fim_hash.c -o syscheckd/fim_hash-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/fim_reconcile.c -o syscheckd/fim_reconcile-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/run_check.c -o syscheckd/run_check-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c syscheckd/syscheck_path.c -o syscheckd/syscheck_path-wfu.o
	$(CC) $(WINFIM_CFLAGS) -c shared/win_path.c -o shared/win_path-wfu.o
	$(CC) -DCLIENT -DWIN32 -I./tests/regressions/winfim_standin \
		-I./syscheckd -I./headers -I./ -Wall -Wextra \
		-o $@ tests/regressions/issue_win_fim_unicode_paths.c \
		syscheckd/create_db-wfu.o syscheckd/run_realtime-wfu.o \
		syscheckd/fim_dir-wfu.o syscheckd/fim_hash-wfu.o \
		syscheckd/fim_reconcile-wfu.o syscheckd/run_check-wfu.o \
		syscheckd/syscheck_path-wfu.o shared/win_path-wfu.o \
		-Wl,--start-group os_crypto.a shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Logcollector POSIX Low hardening: command non-blocking, fullcommand empty/SHA256,
# audit long/no-stall, djb_multilog, multiline, long continuations, modsec H, mysql.
issue_logcollector_low_hardening: \
		tests/regressions/issue_logcollector_low_hardening.c \
		logcollector/read_command.o logcollector/read_fullcommand.o \
		logcollector/read_audit.o logcollector/read_djb_multilog.o \
		logcollector/read_multiline.o logcollector/read_mssql_log.o \
		logcollector/read_postgresql_log.o logcollector/read_multiline_indented.o \
		logcollector/read_modsec_audit.o logcollector/read_mysql_log.o \
		logcollector/logr_fgets.o os_crypto.a shared.a os_regex.a
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_logcollector_low_hardening.c \
		logcollector/read_command.o logcollector/read_fullcommand.o \
		logcollector/read_audit.o logcollector/read_djb_multilog.o \
		logcollector/read_multiline.o logcollector/read_mssql_log.o \
		logcollector/read_postgresql_log.o logcollector/read_multiline_indented.o \
		logcollector/read_modsec_audit.o logcollector/read_mysql_log.o \
		logcollector/logr_fgets.o \
		-Wl,--start-group os_crypto.a shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Syscheckd POSIX/shared Low hardening: configured file entries, glob/dup
# continuation, wildcard symlink fence, trailing-slash realtime, moved dir
# children, watch quota, dir attrib rescan, replaced root poll, warn ratelimit.
issue_syscheckd_low_hardening: \
		tests/regressions/issue_syscheckd_low_hardening.c \
		syscheckd/create_db.o syscheckd/fim_dir.o syscheckd/fim_hash.o \
		syscheckd/fim_reconcile.o syscheckd/run_check.o \
		syscheckd/run_realtime.o syscheckd/seechanges.o \
		syscheckd/syscheck_path.o \
		rootcheck.a config.a os_crypto.a shared.a os_net.a os_regex.a os_xml.a
	$(CC) $(CFLAGS) -DINOTIFY_ENABLED -I./syscheckd -o $@ \
		tests/regressions/issue_syscheckd_low_hardening.c \
		syscheckd/create_db.o syscheckd/fim_dir.o syscheckd/fim_hash.o \
		syscheckd/fim_reconcile.o syscheckd/run_check.o \
		syscheckd/run_realtime.o syscheckd/seechanges.o \
		syscheckd/syscheck_path.o \
		-Wl,--start-group rootcheck.a config.a os_crypto.a shared.a os_net.a os_regex.a os_xml.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Windows logcollector Low hardening: event source ':' sanitization,
# update_bookmark double fclose, unpaired UTF-16 surrogate, unresolved %%n.
issue_win_logcollector_low_hardening: \
		tests/regressions/issue_win_logcollector_low_hardening.c \
		logcollector/read_win_el.c shared.a os_regex.a
	$(CC) $(CFLAGS) -DWIN32_EL_HOST_TEST -I./logcollector \
		-c logcollector/read_win_el.c -o logcollector/read_win_el-winlc.o
	$(CC) $(CFLAGS) -o $@ \
		tests/regressions/issue_win_logcollector_low_hardening.c \
		logcollector/read_win_el-winlc.o \
		-Wl,--start-group shared.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Windows syscheckd Registry & Realtime Low hardening (12 findings).
issue_win_syscheckd_low_hardening: \
		tests/regressions/issue_win_syscheckd_low_hardening.c \
		syscheckd/win-registry.c syscheckd/winreg_path.c \
		tests/regressions/winreg_standin/windows.h \
		shared.a os_crypto.a os_regex.a
	$(CC) -g -O2 -w -DCLIENT -DWIN32 -DARGV0=\"ossec-agent\" \
		-I./tests/regressions/winreg_standin -I./ -I./headers -I./syscheckd \
		-c syscheckd/win-registry.c \
		-o syscheckd/win-registry-winsk.o
	$(CC) $(CFLAGS) -DCLIENT -DWIN32 \
		-I./tests/regressions/winreg_standin -I./ -I./headers -I./syscheckd -o $@ \
		tests/regressions/issue_win_syscheckd_low_hardening.c \
		syscheckd/win-registry-winsk.o syscheckd/winreg_path.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# Related-to-previously-sent Low hardening (inode hash cache, multiline EOF rewind,
# readel max_lines, diff quota inode cost, realtime symlink watch).
issue_related_low_hardening: \
		tests/regressions/issue_related_low_hardening.c \
		syscheckd/fim_hash.c syscheckd/fim_dir.c \
		logcollector/read_multiline.c logcollector/logr_fgets.c \
		shared.a os_crypto.a os_regex.a
	$(CC) $(CFLAGS) -I./syscheckd -I./logcollector -o $@ \
		tests/regressions/issue_related_low_hardening.c \
		syscheckd/fim_hash.c syscheckd/fim_dir.c \
		logcollector/read_multiline.c logcollector/logr_fgets.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# 7 analysisd ordinary bugs (cleanevent short msg, accumulator last-wins,
# FTS decoder name length, event list timeframe trim, late shard skip,
# msg_lane == shard_id, weekly stats day counter).
issue_analysisd_bugs: \
		tests/regressions/issue_analysisd_bugs.c \
		analysisd/cleanevent.c analysisd/accumulator.c analysisd/fts.c \
		analysisd/eventinfo.c analysisd/eventinfo_list.c \
		analysisd/correlation_shard.c analysisd/stats.c \
		shared.a os_regex.a os_xml.a
	$(CC) $(CFLAGS) -DTESTRULE -I./analysisd -c analysisd/fts.c -o analysisd/fts-adbugs.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/cleanevent.c -o analysisd/cleanevent-adbugs.o
	$(CC) $(CFLAGS) -I./analysisd -c analysisd/stats.c -o analysisd/stats-adbugs.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_analysisd_bugs.c \
		analysisd/cleanevent-adbugs.o analysisd/accumulator.c \
		analysisd/fts-adbugs.o analysisd/eventinfo.c \
		analysisd/eventinfo_list.c analysisd/correlation_shard.c \
		analysisd/stats-adbugs.o \
		-Wl,--start-group shared.a os_regex.a os_xml.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

# 8 Windows agent & rootcheck ordinary bugs (bookmark off-by-one, el_sstring
# stale slots, truncated DACLs, Unix agent policy FIFO, ADS UTF-16LE names,
# Win32 registry view || bug, comma-separated f: lists, long-path truncation).
issue_win_rootcheck_bugs: \
		tests/regressions/issue_win_rootcheck_bugs.c \
		rootcheck/win-common.c rootcheck/rk_policy_open.c \
		rootcheck/common.c rootcheck/rk_limits.c \
		shared.a os_regex.a os_crypto.a
	$(CC) $(CFLAGS) -DCLIENT -I./rootcheck -c rootcheck/rk_policy_open.c -o rootcheck/rk_policy_open-winrk.o
	$(CC) $(CFLAGS) -I./rootcheck -o $@ \
		tests/regressions/issue_win_rootcheck_bugs.c \
		rootcheck/win-common.c rootcheck/rk_policy_open-winrk.o \
		rootcheck/common.c rootcheck/rk_limits.c \
		-Wl,--start-group shared.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

# Final 5 ordinary bugs (__gethour minute OOB, csyslogd TCP peer close,
# monitord queue reconnect, seechanges orphan prune, srandom_init before chroot).
issue_remaining_ordinary_bugs: \
		tests/regressions/issue_remaining_ordinary_bugs.c \
		os_csyslogd/csyslog_send.c monitord/monitor_agents.c \
		syscheckd/seechanges.c \
		shared.a os_net.a os_regex.a os_crypto.a
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -c os_csyslogd/csyslog_send.c -o os_csyslogd/csyslog_send-rembugs.o
	$(CC) $(CFLAGS) -I./monitord -c monitord/monitor_agents.c -o monitord/monitor_agents-rembugs.o
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -DSEECHANGES_PRUNE_WAIT=0 -I./syscheckd \
		-c syscheckd/seechanges.c -o syscheckd/seechanges-rembugs.o
	$(CC) $(CFLAGS) -I./os_csyslogd -I./external/cJSON -I./monitord -I./syscheckd -o $@ \
		tests/regressions/issue_remaining_ordinary_bugs.c \
		os_csyslogd/csyslog_send-rembugs.o \
		monitord/monitor_agents-rembugs.o \
		syscheckd/seechanges-rembugs.o \
		-Wl,--start-group shared.a os_net.a os_regex.a os_crypto.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_win_file_diff: tests/regressions/issue_win_file_diff.c syscheckd/seechanges.c shared.a os_crypto.a os_regex.a
	$(CC) $(CFLAGS) -DDEFAULTDIR=\".\" -I./syscheckd -o $@ \
		tests/regressions/issue_win_file_diff.c \
		syscheckd/seechanges.c \
		-Wl,--start-group shared.a os_crypto.a os_regex.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto

issue_460_qa_fixes: tests/regressions/issue_460_qa_fixes.c \
		analysisd/decoders/syscheck.c shared/read-agents.c \
		config/localfile-config.c config.a shared.a
	$(CC) $(CFLAGS) -DOSSEC_SYSCHECK_TEST -DSYSCHECK_DIR=\"queue/syscheck\" \
		-I./analysisd -c analysisd/decoders/syscheck.c \
		-o analysisd/decoders/syscheck-460qa.o
	$(CC) $(CFLAGS) -DSYSCHECK_DIR=\"queue/syscheck\" \
		-c shared/read-agents.c -o shared/read-agents-460qa.o
	$(CC) $(CFLAGS) -I./analysisd -o $@ \
		tests/regressions/issue_460_qa_fixes.c \
		analysisd/decoders/syscheck-460qa.o \
		shared/read-agents-460qa.o \
		-Wl,--start-group config.a shared.a os_regex.a os_xml.a os_net.a os_crypto.a os_zlib.a libcJSON.a -Wl,--end-group \
		-lpcre2-8 -lm -lpthread -lssl -lcrypto -lz

issue_win_openssl_no_load_config: tests/regressions/issue_win_openssl_no_load_config.c \
		shared/win_openssl_init.c headers/win_openssl_init.h
	$(CC) $(CFLAGS) -o $@ tests/regressions/issue_win_openssl_no_load_config.c -lcrypto

clean:
	rm -f $(REGRESSION_BINS) config-pund.a \
		os_execd/timeout_dup-snx.o \
		os_execd/timeout_dup-2lg.o \
		os_dbd/alert-sint.o os_dbd/db_op-sint.o \
		os_csyslogd/escape-rxu.o os_csyslogd/alert-rxu.o os_csyslogd/csyslogd-rxu.o \
		os_csyslogd/escape-grfz.o \
		os_auth/auth_pass-zo60.o \
		addagent/validate-5t5q.o \
		analysisd/eventinfo-myqz.o analysisd/eventinfo_list-myqz.o \
		analysisd/eventinfo-comment.o analysisd/eventinfo_list-comment.o \
		analysisd/cleanevent-1668.o analysisd/eventinfo-1668.o \
		analysisd/eventinfo_list-1668.o analysisd/accumulator-1668.o \
		analysisd/cleanevent-1668oa.o analysisd/eventinfo-1668oa.o \
		analysisd/eventinfo_list-1668oa.o \
		analysisd/decoders/plugins/ossecalert_decoder-1668oa.o \
		analysisd/cleanevent-1814.o \
		analysisd/cleanevent-8r0.o analysisd/eventinfo-8r0.o \
		analysisd/eventinfo_list-8r0.o \
		os_auth/ssl-2100.o os_auth/ssl-rejlog.o \
		logcollector/read_multiline-underflow.o \
		os_crypto/shared/msgs-checksum.o \
		os_crypto/blowfish/bf_op-checksum.o \
		os_crypto/blowfish/bf_enc-checksum.o \
		os_crypto/blowfish/bf_skey-checksum.o \
		os_crypto/md5/md5-checksum.o \
		os_crypto/md5/md5_op-checksum.o \
		os_crypto/shared/msgs-empty.o \
		os_crypto/blowfish/bf_op-empty.o \
		os_crypto/blowfish/bf_enc-empty.o \
		os_crypto/blowfish/bf_skey-empty.o \
		os_crypto/md5/md5-empty.o \
		os_crypto/md5/md5_op-empty.o \
		os_crypto/shared/msgs-bfpart.o \
		os_crypto/blowfish/bf_op-bfpart.o \
		os_crypto/blowfish/bf_enc-bfpart.o \
		os_crypto/blowfish/bf_skey-bfpart.o \
		os_crypto/md5/md5-bfpart.o \
		os_crypto/md5/md5_op-bfpart.o \
		os_crypto/shared/msgs-aesstale.o \
		os_crypto/shared/msgs-shortframe.o \
		os_crypto/blowfish/bf_op-shortframe.o \
		os_crypto/blowfish/bf_enc-shortframe.o \
		os_crypto/blowfish/bf_skey-shortframe.o \
		os_crypto/md5/md5-shortframe.o \
		os_crypto/md5/md5_op-shortframe.o \
		os_zlib/os_zlib-shortframe.o \
		os_crypto/shared/keys-kss.o \
		analysisd/decoders/plugins/ossecalert_decoder-ht.o \
		analysisd/dodiff-ht.o \
		analysisd/eventinfo-ht.o \
		analysisd/eventinfo_list-ht.o \
		analysisd/lists_list-wi6.o \
		shared/file_op-wjnd.o \
		monitord/monitor_agents-u64.o \
		analysisd/cleanevent-u64.o \
		analysisd/eventinfo-u64.o \
		analysisd/eventinfo_list-u64.o \
		shared/file-queue-7odk.o \
		syscheckd/run_realtime-dxp.o \
		shared/fim_sum_op-dxp.o \
		syscheckd/run_realtime-16q.o \
		syscheckd/run_realtime-uiz.o \
		logcollector/read_win_el-zno.o \
		os_auth/check_cert-5bg.o \
		analysisd/analysisd-r3z.o \
		os_csyslogd/csyslog_send-q0u.o \
		os_csyslogd/csyslogd-9q8.o \
		os_csyslogd/csyslogd-id0.o \
		os_csyslogd/json-queue-nceh.o \
		logcollector/logcollector-ygx.o \
		logcollector/rotate-ygx.o \
		logcollector/logr_fgets-ygx.o \
		addagent/validate-m5jt0jcl.o \
		addagent/validate-bkswap.o \
		os_execd/exec-mon246f3.o \
		os_execd/exec-mon246f3.c \
		logcollector/read_audit-ud31vlyl.o \
		logcollector/read_audit-ud31vlyl.c \
		analysisd/decoders/syscheck-8sti.o \
		analysisd/decoders/syscheck-extract.o \
		rootcheck/common-6wl.o \
		analysisd/decoders/decoder-2d3.o \
		analysisd/decoders/syscheck-tzmh.o \
		analysisd/cleanevent-j9qh.o \
		analysisd/decoders/syscheck-rbaky.o \
		analysisd/decoders/rootcheck-rbaky.o \
		analysisd/fts-4ojp.o \
		analysisd/fts-mqq5.o \
		os_csyslogd/alert-grfz.o \
		os_csyslogd/json-queue-dj9.o \
		analysisd/alerts/log-blankline.o \
		analysisd/cleanevent-blankline.o \
		analysisd/decoders/rootcheck-dbidx.o \
		syscheckd/create_db-wfu.o syscheckd/run_realtime-wfu.o \
		syscheckd/fim_dir-wfu.o syscheckd/fim_hash-wfu.o \
		syscheckd/fim_reconcile-wfu.o syscheckd/run_check-wfu.o \
		syscheckd/syscheck_path-wfu.o shared/win_path-wfu.o \
		analysisd/decoders/syscheck-2508.o shared/read-agents-2508.o \
		analysisd/decoders/syscheck-460qa.o shared/read-agents-460qa.o \
		analysisd/fts-adlow.o analysisd/decoders/hostinfo-adlow.o analysisd/dodiff-adlow.o \
		os_csyslogd/csyslog_tls-cslow.o os_csyslogd/csyslog_send-cslow.o \
		os_dbd/alert-mdlow.o rootcheck/common-mdlow.o monitord/compress_log-mdlow.o \
		logcollector/read_win_el-winlc.o \
		syscheckd/win-registry-winsk.o \
		analysisd/fts-adbugs.o analysisd/cleanevent-adbugs.o analysisd/stats-adbugs.o \
		rootcheck/rk_policy_open-winrk.o \
		os_csyslogd/csyslog_send-rembugs.o monitord/monitor_agents-rembugs.o \
		syscheckd/seechanges-rembugs.o
