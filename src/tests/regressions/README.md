# Analysisd / pipeline regression tests
#
# From `src/` after building the server target:
#
#   make TARGET=server -j$(nproc)
#   make regression
#
# Or directly:
#
#   make -f tests/regressions/Makefile
#   make -f tests/regressions/Makefile check
#
# Shared queue/thread unit tests (automated):
#
#   make -C shared/tests check
#
# Interactive helpers (prime/hash/merge/ip) are optional:
#   make -C shared/tests legacy_helpers
#
# Covered binaries (make check):
#   - issue_1079_last_events_uaf       frequency last_events ownership
#   - issue_correlation_agent_shard    location EventList isolation +
#                                      if_matched_sid cross-location
#   - issue_matched_other_source       composite alert of one source does not end
#                                      the history search of another
#   - issue_markgroup_dup_link         OS_MarkGroup links each if_matched_group list once
#   - issue_custom_alert_token_reexpand custom_alert_output expands tokens in one pass
#   - issue_alerts_log_blank_line      empty line in event text must not end an alerts.log record
#   - issue_rootcheck_db_index         per-agent rootcheck DB hash index and size cap
#   - issue_1748_sid_list_crash        sid_prev_matched overflow + free callback
#   - issue_sid_list_noisy_agent       if_matched_sid history not capped by a count shared by all agents
#   - issue_prev_matched_race          if_matched_sid list lock across match threads
#   - issue_1274_auth_ipv6_key         auth IPv6 key handling
#   - issue_2065_sender_counter        sender_counter isolated from agent 0 rids
#   - issue_fbj3la25_rids_counter_reload  agent rids stored before OS_FreeKeys (reload)
#   - issue_958_reload_keeps_agents    reload only touches agents that changed
#   - issue_ja2nxew1_reject_log        remoted pre-auth reject log burst limit
#   - issue_739qmecr_readsecmsg_uncompress  ReadSecMSG inflate respects buffer_max
#   - issue_1611_local_ip_bind         remoted local_ip / ipv6 bind family
#   - issue_addrconfig_wildcard_bind   ipv6=no wildcard bind without AI_ADDRCONFIG
#   - issue_1668_agent_hostname        agent name vs device hostname split;
#                                      accumulator scoped per agent (ZQN8MYKG)
#   - issue_1668_ossecalert_hostname   OSSECAlert decoder vs owned hostname (double free)
#   - jsonout_default                  jsonout_output on when the XML tag is omitted
#   - sonicwall_thread_match           SonicWall plugin decoder regex captures in
#                                      a decode worker's thread match; per-event type
#   - issue_1814_control_chars         strip controls, keep UTF-8
#   - issue_cleanevent_date_oob        umlaut/Suricata date-probe bounds
#   - issue_1953_xml_recursion         OS_ReadXML recursion limit
#   - xml_attributes_recursion         OS_ReadXML iterative attributes (stack exhaustion)
#   - issue_2100_authd_ssl             authd SSL context flags
#   - issue_authd_reject_log           authd refused-connection & invalid-password log burst limits
#   - getalert_empty_filename          GetAlertData empty syscheck path
#   - getalert_skipped_record          GetAlertData skips unflagged/malformed alerts to blank line
#   - issue_v1et38ca_queue_cloexec     queue sockets and fopen_regular logs are close-on-exec
#   - issue_7gfaz6g7_link_owner        logcollector does not follow a user-controlled log link
#   - issue_uhnk_indent_split          multi-line_indented keeps a tab-only line in the record
#   - issue_c0rc0vnh_budget_rewind     postgresql_log sends a record that fills max_lines
#   - issue_qc8gksjf_modsec_skip       modsec rewind clears skip_to_nl
#   - issue_logcollector_rotation      rotated stream kept; regrown file counts as truncated
#   - checksum_short_message           CheckSum rejects sub-digest lengths
#   - issue_empty_ciphertext           ReadSecMSG rejects empty/oversized body
#   - issue_bf_partial_block           ReadSecMSG rejects Blowfish body of partial blocks
#   - issue_aes_stale_cleartext        ReadSecMSG parses only AES decrypted length
#   - issue_readsecmsg_short_frame     ReadSecMSG rejects frames shorter than the counter header
#   - issue_agent_recv_counter_store   agent persists receive counter on every accepted msg
#   - issue_remoted_nofile_agents      remoted raises RLIMIT_NOFILE for MAX_AGENTS rids
#   - issue_keys_same_second           OS_CheckUpdateKeys notices same-second key append
#   - issue_win_execd_cmd_injection    WinExecd AR args safe for cmd.exe
#   - issue_win_timeout_server_blocked Windows agent lifts timed AR while the server is silent
#   - issue_logs_symlink_nofollow      open_log_append refuses log symlinks
#   - issue_ar_location_injection      AR hdr truncates location at "->"
#   - issue_ads_stream_overflow        ADS BackupRead buffer fits NTFS names
#   - issue_win_parent_folder          WIN32 "\.." not hidden by "/..name"
#   - issue_win_push_name_traversal    pushed file name stays inside shared/ on Windows
#   - issue_syscheck_prefix_sum_size   sk_db_entry must not embed OS_MAXSTR
#   - issue_bind_unix_chmod_race       BindUnixDomain must not chmod path (symlink race)
#   - issue_read_dir_path_overflow     read_dir path join must not wrap near PATH_MAX
#   - issue_ossecalert_field_injection ossecalert forward must sanitize ';' in fields
#   - issue_3vn001l2_prefilter_retire  retire prefilter_cmd (no popen sink)
#   - issue_c186ep5n_nodiff_size       per-node nodiff_size (plain vs sregex)
#   - issue_96vsxf8b_diff_store_symlink refuse unsafe report_changes queue/diff store
#   - issue_s3eu4a19_crawler_dns       is_valid_crawler must not call DNS
#   - issue_ktgcyz58_getalert_headers  GetAlertData must not parse event text as headers
#   - issue_35jw8ghu_log_rollover      forward-only day rollover + FileMon inode reopen
#   - issue_rnce3so7_syslog_long_line  read_syslog truncates long lines / keeps NULs
#   - issue_h2jmyhxz_maild_subject_underflow  mail subject cut no location[-1] write
#   - issue_3wkk50ne_oshash_collisions        OSHash resists Thue-Morse key collisions
#   - issue_8sti0q1e_syscheck_linear_miss     no linear DB scan on healthy index miss
#   - issue_fim_periodic_delete               periodic FIM reconciles missing files
#   - issue_fim_registry_delete               registry FIM emits -1 for deleted keys
#   - issue_fim_registry_empty_key            empty registry keys are baselined
#   - issue_fim_wow64_sysnative               WoW64 System32 remaps to Sysnative
#   - issue_nnt5qozk_execd_permanent_timeout  AR timeout check maintains permanent blocks and max timeout
#   - issue_ghsa_p82h_execd_srcip             execq address is an IP or host name, not a path
#   - issue_ghsa_p82h_ip_customblock.sh       ip-customblock.sh stays inside /ipblock
#                                            (shell script, run by make check)
#   - issue_authd_name_traversal              OS_IsValidName rejects .. / .hidden
#
# Also invoked from `make regression` (own Makefiles):
#   - src/os_maild/tests               mail list, SMS queue, shutdown gate, mail utils
#   - src/os_auth/tests                auth connection drop
#
# Additional scripts without unified Make targets (manual / historical):
#   issue_1817_uaf_fix.c, issue_1818_syscheck_uaf.c, issue_2056_repro_crash.c
#
# Notes for new tests:
#   - Define TLS time globals with `__thread` (`c_time`, `__crt_hour`, `__crt_wday`)
#     so they link against analysisd objects that use thread-local clock state.
#   - Call `os_mutex_init(&rule->mutex, NULL)` on any RuleInfo used with Search_*.
#   - Do not stub `OS_GetLastEvent` when linking `eventinfo_list-live.o`.
#
# Correlation / shard semantics (pipeline rule_matching_threads > 1):
#   - EventList history used by Search_LastEvents is **per location-hashed shard**.
#   - Frequency/context that must span multiple agents should use if_matched_sid
#     or if_matched_group (those lists remain global under prev_matched_mutex).
#   - Migration checklist: inventory multi-agent frequency rules → convert to
#     if_matched_sid/group → keep pure Search_LastEvents only for local correlation.
#   - Ops: events_received, events_dropped*, alerts_dropped*, archives_dropped*,
#     raw_input_queue_*, fts_queue_*, and *_delta fields in ossec-analysisd.state.
#     Raise queue sizes, lower EPS, or tune analysisd.*_push_wait_ms /
#     input_demux_threads / raw_input_queue_size — no sync fallback for mid-pipe
#     drops (alerts still sync-fall back).
#   - Rate-limited merror WARN "pipeline queue pressure" also fires under drop load.
#
# Soak SLO / Nested replacement checklist (rule_matching_threads >= 2):
#   1. Build/install ossec-analysisd; refresh etc/internal_options.conf knobs.
#   2. ossec-control stop; kill leftover ossec-analysisd PIDs; confirm none remain.
#   3. ossec-control start; confirm exactly one analysisd PID and pipeline log line
#      (input_demux, shards); expect shard correlation reminder when shards > 1.
#   4. .state: events_received increasing; statistical/raw/fts queue_* present;
#      events_dropped_delta and events_dropped_shard_delta ~0 after settle;
#      alerts flowing; Check_Hour uses statistical writer when stats enabled.
#   5. Short burst should be absorbed by raw/demux wait_ms without sustained
#      mid-pipe deltas; sustained overload may increment drops (expected).
#
# Wave 4 product planes (SCA/syscollector/winevt/dbsync/upgrade): deferred until
# Waves 1–3 soak SLOs hold and product names a cutover plane.
