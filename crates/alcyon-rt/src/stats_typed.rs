// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2000-2026 Willy Tarreau and HAProxy contributors. See LICENSE.

//! Tag and type tables for `show stat typed|json` and `show info typed|json`,
//! measured on HAProxy 3.5-dev8-885761-29 (see tasks/T245-progress.md).
//!
//! Where it is called: `applet.rs` `handle_show_stat` / `handle_show_info` pick a
//! [`StatFormat`]; `stats.rs` hands every row to [`emit_stat_row`] and the `show info`
//! pairs to [`render_info`].

use crate::stats::STAT_FIELDS;

/// The three renderings of `show stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatFormat {
    Csv,
    Typed,
    Json,
}

/// `(name, tags, type, desc)` per `show stat` field: origin, nature, scope and persistence
/// letters as `typed` prints them, and the description the `desc` word appends as `:"<desc>"`,
/// copied from `HAProxy`'s `stat_cols_px` byte for byte. Backends differ for three fields (see
/// `stat_tags`).
pub(crate) static STAT_TAGS: &[(&str, &str, &str, &str)] = &[
    ("pxname", "KNSV", "str", "Proxy name"),
    ("svname", "KNSV", "str", "Server name"),
    ("scur", "MGPV", "u32", "Number of current sessions on the frontend, backend or server"),
    ("smax", "MMPV", "u32", "Highest value of current sessions encountered since process started"),
    ("slim", "CLPV", "u32", "Frontend/listener/server's maxconn, backend's fullconn"),
    ("stot", "MCPP", "u64", "Total number of sessions since process started"),
    ("bin", "MCPP", "u64", "Total number of request bytes since process started"),
    ("bout", "MCPP", "u64", "Total number of response bytes since process started"),
    ("dreq", "MCPP", "u64", "Total number of denied requests since process started"),
    ("dresp", "MCPP", "u64", "Total number of denied responses since process started"),
    ("ereq", "MCPP", "u64", "Total number of invalid requests since process started"),
    ("status", "SGPV", "str", "Frontend/listen status: OPEN/WAITING/FULL/STOP; backend: UP/DOWN; server: last check status"),
    ("pid", "KGPV", "u32", "Relative worker process number (1)"),
    ("iid", "KGSV", "u32", "Frontend or Backend numeric identifier ('id' setting)"),
    ("sid", "KGSV", "u32", "Server numeric identifier ('id' setting)"),
    ("type", "CGSV", "u32", "Type of the object (Listener, Frontend, Backend, Server)"),
    ("rate", "MRPP", "u32", "Total number of sessions processed by this object over the last second (sessions for listeners/frontends, requests for backends/servers)"),
    ("rate_lim", "CLPV", "u32", "Limit on the number of sessions accepted in a second (frontend only, 'rate-limit sessions' setting)"),
    ("rate_max", "MMPV", "u32", "Highest value of sessions per second observed since the worker process started"),
    ("hrsp_1xx", "MCPP", "u64", "Total number of HTTP responses with status 100-199 returned by this object since the worker process started"),
    ("hrsp_2xx", "MCPP", "u64", "Total number of HTTP responses with status 200-299 returned by this object since the worker process started"),
    ("hrsp_3xx", "MCPP", "u64", "Total number of HTTP responses with status 300-399 returned by this object since the worker process started"),
    ("hrsp_4xx", "MCPP", "u64", "Total number of HTTP responses with status 400-499 returned by this object since the worker process started"),
    ("hrsp_5xx", "MCPP", "u64", "Total number of HTTP responses with status 500-599 returned by this object since the worker process started"),
    ("hrsp_other", "MCPP", "u64", "Total number of HTTP responses with status <100, >599 returned by this object since the worker process started (error -1 included)"),
    ("req_rate", "MRPP", "u32", "Number of HTTP requests processed over the last second on this object"),
    ("req_rate_max", "MMPV", "u32", "Highest value of http requests observed since the worker process started"),
    ("req_tot", "MCPP", "u64", "Total number of HTTP requests processed by this object since the worker process started"),
    ("comp_in", "MCPP", "u64", "Total number of bytes submitted to the HTTP compressor for this object since the worker process started"),
    ("comp_out", "MCPP", "u64", "Total number of bytes emitted by the HTTP compressor for this object since the worker process started"),
    ("comp_byp", "MCPP", "u64", "Total number of bytes that bypassed HTTP compression for this object since the worker process started (CPU/memory/bandwidth limitation)"),
    ("comp_rsp", "MCPP", "u64", "Total number of HTTP responses that were compressed for this object since the worker process started"),
    ("mode", "CGSV", "str", "'mode' setting (tcp/http/health/cli/spop)"),
    ("conn_rate", "MRPP", "u32", "Number of new connections accepted over the last second on the frontend for this worker process"),
    ("conn_rate_max", "MMPV", "u32", "Highest value of connections per second observed since the worker process started"),
    ("conn_tot", "MCPP", "u64", "Total number of new connections accepted on this frontend since the worker process started"),
    ("intercepted", "MCPP", "u64", "Total number of HTTP requests intercepted on the frontend (redirects/stats/services) since the worker process started"),
    ("dcon", "MCPP", "u64", "Total number of incoming connections blocked on a listener/frontend by a tcp-request connection rule since the worker process started"),
    ("dses", "MCPP", "u64", "Total number of incoming sessions blocked on a listener/frontend by a tcp-request connection rule since the worker process started"),
    ("wrew", "MCPP", "u64", "Total number of failed HTTP header rewrites since the worker process started"),
    ("cache_lookups", "MCPP", "u64", "Total number of HTTP requests looked up in the cache on this frontend/backend since the worker process started"),
    ("cache_hits", "MCPP", "u64", "Total number of HTTP requests not found in the cache on this frontend/backend since the worker process started"),
    ("eint", "MCPP", "u64", "Total number of internal errors since process started"),
    ("sess_other", "MCPV", "u64", "Total number of sessions other than HTTP since process started"),
    ("h1sess", "MCPP", "u64", "Total number of HTTP/1 sessions since process started"),
    ("h2sess", "MCPP", "u64", "Total number of HTTP/2 sessions since process started"),
    ("h3sess", "MCPP", "u64", "Total number of HTTP/3 sessions since process started"),
    ("req_other", "MCPP", "u64", "Total number of sessions other than HTTP processed by this object since the worker process started"),
    ("h1req", "MCPP", "u64", "Total number of HTTP/1 sessions processed by this object since the worker process started"),
    ("h2req", "MCPP", "u64", "Total number of hTTP/2 sessions processed by this object since the worker process started"),
    ("h3req", "MCPP", "u64", "Total number of HTTP/3 sessions processed by this object since the worker process started"),
    ("reqbin", "MCPP", "u64", "Total number of request bytes received since process started"),
    ("reqbout", "MCPP", "u64", "Total number of request bytes sent since process started"),
    ("resbin", "MCPP", "u64", "Total number of response bytes received since process started"),
    ("resbout", "MCPP", "u64", "Total number of response bytes sent since process started"),
    ("cache_hint_hits", "MCPP", "u64", "Total number of HTTP requests for which a 103 Early Hints response was emitted from the cache on this frontend/backend since the worker process started"),
    ("h2_headers_rcvd", "MCPV", "u64", "Total number of received HEADERS frames"),
    ("h2_data_rcvd", "MCPV", "u64", "Total number of received DATA frames"),
    ("h2_settings_rcvd", "MCPV", "u64", "Total number of received SETTINGS frames"),
    ("h2_rst_stream_rcvd", "MCPV", "u64", "Total number of received RST_STREAM frames"),
    ("h2_goaway_rcvd", "MCPV", "u64", "Total number of received GOAWAY frames"),
    ("h2_detected_conn_protocol_errors", "MCPV", "u64", "Total number of connection protocol errors"),
    ("h2_detected_strm_protocol_errors", "MCPV", "u64", "Total number of stream protocol errors"),
    ("h2_rst_stream_resp", "MCPV", "u64", "Total number of RST_STREAM sent on detected error"),
    ("h2_goaway_resp", "MCPV", "u64", "Total number of GOAWAY sent on detected error"),
    ("h2_open_connections", "MGPV", "u64", "Count of currently open connections"),
    ("h2_backend_open_streams", "MGPV", "u64", "Count of currently open streams"),
    ("h2_total_connections", "MCPV", "u64", "Total number of connections"),
    ("h2_backend_total_streams", "MCPV", "u64", "Total number of streams"),
    ("ssl_sess", "MCPV", "u64", "Total number of ssl sessions established"),
    ("ssl_reused_sess", "MCPV", "u64", "Total number of ssl sessions reused"),
    ("ssl_failed_handshake", "MCPV", "u64", "Total number of failed handshake"),
    ("ssl_ocsp_staple", "MCPV", "u64", "Total number of stapled OCSP responses"),
    ("ssl_failed_ocsp_staple", "MCPV", "u64", "Total number of failed OCSP stapling (expired or error)"),
    ("h1_open_connections", "MGPV", "u64", "Count of currently open connections"),
    ("h1_open_streams", "MGPV", "u64", "Count of currently open streams"),
    ("h1_total_connections", "MCPV", "u64", "Total number of connections"),
    ("h1_total_streams", "MCPV", "u64", "Total number of streams"),
    ("h1_bytes_in", "MCPV", "u64", "Total number of bytes received"),
    ("h1_bytes_out", "MCPV", "u64", "Total number of bytes send"),
    ("h1_spliced_bytes_in", "MCPV", "u64", "Total number of bytes received using kernel splicing"),
    ("h1_spliced_bytes_out", "MCPV", "u64", "Total number of bytes sendusing kernel splicing"),
    ("addr", "CGSV", "str", "Server's address:port, shown only if show-legends is set, or at levels oper/admin for the CLI"),
    ("proto", "SGPV", "str", "Protocol"),
    ("qcur", "MGPV", "u32", "Number of current queued connections"),
    ("qmax", "MMPV", "u32", "Highest value of queued connections encountered since process started"),
    ("econ", "MCPP", "u64", "Total number of failed connections to server since the worker process started"),
    ("eresp", "MCPP", "u64", "Total number of invalid responses since the worker process started"),
    ("wretr", "MCPP", "u64", "Total number of server connection retries since the worker process started"),
    ("wredis", "MCPP", "u64", "Total number of server redispatches due to connection failures since the worker process started"),
    ("weight", "MaPV", "u32", "Server's effective weight, or sum of active servers' effective weights for a backend"),
    ("act", "SGPV", "u32", "Total number of active UP servers with a non-zero weight"),
    ("bck", "SGPV", "u32", "Total number of backup UP servers with a non-zero weight"),
    ("chkfail", "MCPP", "u64", "Total number of failed individual health checks per server/backend, since the worker process started"),
    ("chkdown", "MCPP", "u64", "Total number of failed checks causing UP to DOWN server transitions, per server/backend, since the worker process started"),
    ("hanafail", "MCPP", "u64", "Total number of failed checks caused by an 'on-error' directive after an 'observe' condition matched"),
    ("lastchg", "MAPP", "u32", "How long ago the last server state changed, in seconds"),
    ("downtime", "MCPV", "u32", "Total time spent in DOWN state, for server or backend"),
    ("qlimit", "CGSV", "u32", "Limit on the number of connections in queue, for servers only (maxqueue argument)"),
    ("throttle", "MaPV", "u32", "Throttling ratio applied to a server's maxconn and weight during the slowstart period (0 to 100%)"),
    ("lbtot", "MCPP", "u64", "Total number of requests routed by load balancing since the worker process started (ignores queue pop and stickiness)"),
    ("check_status", "MOPV", "str", "Status report of the server's latest health check, prefixed with '*' if a check is currently in progress"),
    ("check_duration", "MDPV", "u64", "Total duration of the latest server health check, in milliseconds"),
    ("cli_abrt", "MCPP", "u64", "Total number of requests or connections aborted by the client since the worker process started"),
    ("srv_abrt", "MCPP", "u64", "Total number of requests or connections aborted by the server since the worker process started"),
    ("lastsess", "MAPP", "s32", "How long ago some traffic was seen on this object on this worker process, in seconds"),
    ("last_chk", "MOPV", "str", "Short description of the latest health check report for this server (see also check_desc)"),
    ("last_agt", "MOPV", "str", "Short description of the latest agent check report for this server (see also agent_desc)"),
    ("agent_status", "MOPV", "str", "Status report of the server's latest agent check, prefixed with '*' if a check is currently in progress"),
    ("agent_code", "MOPV", "u32", "Status code reported by the latest server agent check"),
    ("agent_duration", "MDPV", "u64", "Total duration of the latest server agent check, in milliseconds"),
    ("agent_desc", "MOPV", "str", "Textual description of the latest agent check report for this server"),
    ("agent_rise", "CGSV", "u32", "Number of successful agent checks before declaring a server UP (server 'rise' setting)"),
    ("agent_fall", "CGSV", "u32", "Number of failed agent checks before declaring a server DOWN (server 'fall' setting)"),
    ("agent_health", "CGSV", "u32", "Current server agent check level (0..fall-1=DOWN, fall..rise-1=UP)"),
    ("qtime", "MaPV", "u32", "Time spent in the queue, in milliseconds, averaged over the 1024 last requests (backend/server)"),
    ("ctime", "MaPV", "u32", "Time spent waiting for a connection to complete, in milliseconds, averaged over the 1024 last requests (backend/server)"),
    ("rtime", "MaPV", "u32", "Time spent waiting for a server response, in milliseconds, averaged over the 1024 last requests (backend/server)"),
    ("ttime", "MaPV", "u32", "Total request+response time (request+queue+connect+response+processing), in milliseconds, averaged over the 1024 last requests (backend/server)"),
    ("check_desc", "MOPV", "str", "Textual description of the latest health check report for this server"),
    ("check_rise", "CGSV", "u32", "Number of successful health checks before declaring a server UP (server 'rise' setting)"),
    ("check_fall", "CGSV", "u32", "Number of failed health checks before declaring a server DOWN (server 'fall' setting)"),
    ("check_health", "CGSV", "u32", "Current server health check level (0..fall-1=DOWN, fall..rise-1=UP)"),
    ("cookie", "CNSV", "str", "Backend's cookie name or Server's cookie value, shown only if show-legends is set, or at levels oper/admin for the CLI"),
    ("connect", "MCPP", "u64", "Total number of outgoing connection attempts on this backend/server since the worker process started"),
    ("reuse", "MCPP", "u64", "Total number of reused connection on this backend/server since the worker process started"),
    ("srv_icur", "MGPV", "u32", "Current number of idle connections available for reuse on this server"),
    ("src_ilim", "CLPV", "u32", "Limit on the number of available idle connections on this server (server 'pool_max_conn' directive)"),
    ("qtime_max", "MMPV", "u32", "Maximum observed time spent in the queue, in milliseconds (backend/server)"),
    ("ctime_max", "MMPV", "u32", "Maximum observed time spent waiting for a connection to complete, in milliseconds (backend/server)"),
    ("rtime_max", "MMPV", "u32", "Maximum observed time spent waiting for a server response, in milliseconds (backend/server)"),
    ("ttime_max", "MMPV", "u32", "Maximum observed total request+response time (request+queue+connect+response+processing), in milliseconds (backend/server)"),
    ("idle_conn_cur", "MGPV", "u32", "Current number of unsafe idle connections"),
    ("safe_conn_cur", "MGPV", "u32", "Current number of safe idle connections"),
    ("used_conn_cur", "MGPV", "u32", "Current number of connections in use"),
    ("need_conn_est", "MGPV", "u32", "Estimated needed number of connections"),
    ("uweight", "MaPV", "u32", "Server's user weight, or sum of active servers' user weights for a backend"),
    ("srid", "MCPV", "u32", "Server id revision, to prevent server id reuse mixups"),
    ("priv_idle_cur", "MGPV", "u32", "Current number of private idle connections"),
    ("check_code", "MOPV", "u32", "HTTP/SMTP/LDAP status code reported by the latest server health check"),
    ("tracked", "CNSV", "str", "Name of the other server this server tracks for its state"),
    ("algo", "CGSV", "str", "Backend's load balancing algorithm, shown only if show-legends is set, or at levels oper/admin for the CLI"),
    ("agg_server_status", "MGPV", "u32", "Backend's aggregated gauge of servers' status"),
    ("agg_server_check_status", "MGPV", "u32", "[DEPRECATED] Backend's aggregated gauge of servers' status"),
    ("agg_check_status", "MGPV", "u32", "Backend's aggregated gauge of servers' state check status"),
];

/// `(pos, name, tags, type, desc)` per `show info` field, the description the `desc` word
/// appends as `:"<desc>"`, copied from `HAProxy`'s `stat_cols_info` byte for byte.
pub(crate) static INFO_TAGS: &[(u32, &str, &str, &str, &str)] = &[
    (0, "Name", "POSV", "str", "Product name"),
    (1, "Version", "POSV", "str", "Product version"),
    (2, "Release_date", "POSV", "str", "Date of latest source code update"),
    (3, "Nbthread", "CGSV", "u32", "Number of started threads (global.nbthread)"),
    (4, "Nbproc", "CGSV", "u32", "Number of started worker processes (historical, always 1)"),
    (5, "Process_num", "KGPV", "u32", "Relative worker process number (1)"),
    (6, "Pid", "SGPV", "u32", "This worker process identifier for the system"),
    (7, "Uptime", "MDPV", "str", "How long ago this worker process was started (days+hours+minutes+seconds)"),
    (8, "Uptime_sec", "MDPV", "u32", "How long ago this worker process was started (seconds)"),
    (9, "Memmax_MB", "CLPV", "u32", "Worker process's hard limit on memory usage in MB (-m on command line)"),
    (10, "PoolAlloc_MB", "MGPV", "u32", "Amount of memory allocated in pools (in MB)"),
    (11, "PoolUsed_MB", "MGPV", "u32", "Amount of pool memory currently used (in MB)"),
    (12, "PoolFailed", "MCPV", "u32", "Number of failed pool allocations since this worker was started"),
    (13, "Ulimit-n", "CLPV", "u32", "Hard limit on the number of per-process file descriptors"),
    (14, "Maxsock", "CLPV", "u32", "Hard limit on the number of per-process sockets"),
    (15, "Maxconn", "CLPV", "u32", "Hard limit on the number of per-process connections (configured or imposed by Ulimit-n)"),
    (16, "Hard_maxconn", "CLPV", "u32", "Hard limit on the number of per-process connections (imposed by Memmax_MB or Ulimit-n)"),
    (17, "CurrConns", "MGPV", "u32", "Current number of connections on this worker process"),
    (18, "CumConns", "MCPV", "u32", "Total number of connections on this worker process since started"),
    (19, "CumReq", "MCPV", "u32", "Total number of requests on this worker process since started"),
    (20, "MaxSslConns", "MMPV", "u32", "Hard limit on the number of per-process SSL endpoints (front+back), 0=unlimited"),
    (21, "CurrSslConns", "MGPV", "u32", "Current number of SSL endpoints on this worker process (front+back)"),
    (22, "CumSslConns", "MCPV", "u32", "Total number of SSL endpoints on this worker process since started (front+back)"),
    (23, "Maxpipes", "CLPV", "u32", "Hard limit on the number of pipes for splicing, 0=unlimited"),
    (24, "PipesUsed", "MGPV", "u32", "Current number of pipes in use in this worker process"),
    (25, "PipesFree", "MGPV", "u32", "Current number of allocated and available pipes in this worker process"),
    (26, "ConnRate", "MRPV", "u32", "Number of front connections created on this worker process over the last second"),
    (27, "ConnRateLimit", "CLPV", "u32", "Hard limit for ConnRate (global.maxconnrate)"),
    (28, "MaxConnRate", "MMPV", "u32", "Highest ConnRate reached on this worker process since started (in connections per second)"),
    (29, "SessRate", "MRPV", "u32", "Number of sessions created on this worker process over the last second"),
    (30, "SessRateLimit", "CLPV", "u32", "Hard limit for SessRate (global.maxsessrate)"),
    (31, "MaxSessRate", "MRPV", "u32", "Highest SessRate reached on this worker process since started (in sessions per second)"),
    (32, "SslRate", "MRPV", "u32", "Number of SSL connections created on this worker process over the last second"),
    (33, "SslRateLimit", "CLPV", "u32", "Hard limit for SslRate (global.maxsslrate)"),
    (34, "MaxSslRate", "MMPV", "u32", "Highest SslRate reached on this worker process since started (in connections per second)"),
    (35, "SslFrontendKeyRate", "MGPV", "u32", "Number of SSL keys created on frontends in this worker process over the last second"),
    (36, "SslFrontendMaxKeyRate", "MMPV", "u32", "Highest SslFrontendKeyRate reached on this worker process since started (in SSL keys per second)"),
    (37, "SslFrontendSessionReuse_pct", "MGPV", "u32", "Percent of frontend SSL connections which did not require a new key"),
    (38, "SslBackendKeyRate", "MRPV", "u32", "Number of SSL keys created on backends in this worker process over the last second"),
    (39, "SslBackendMaxKeyRate", "MMPV", "u32", "Highest SslBackendKeyRate reached on this worker process since started (in SSL keys per second)"),
    (40, "SslCacheLookups", "MCPV", "u32", "Total number of SSL session ID lookups in the SSL session cache on this worker since started"),
    (41, "SslCacheMisses", "MCPV", "u32", "Total number of SSL session ID lookups that didn't find a session in the SSL session cache on this worker since started"),
    (42, "CompressBpsIn", "MRPV", "u32", "Number of bytes submitted to the HTTP compressor in this worker process over the last second"),
    (43, "CompressBpsOut", "MRPV", "u32", "Number of bytes emitted by the HTTP compressor in this worker process over the last second"),
    (44, "CompressBpsRateLim", "CLPV", "u32", "Limit of CompressBpsOut beyond which HTTP compression is automatically disabled"),
    (45, "ZlibMemUsage", "MGPV", "u32", "Amount of memory currently used by HTTP compression on the current worker process (in bytes)"),
    (46, "MaxZlibMemUsage", "CLPV", "u32", "Limit on the amount of memory used by HTTP compression above which it is automatically disabled (in bytes, see global.maxzlibmem)"),
    (47, "Tasks", "MGPV", "u32", "Total number of tasks in the current worker process (active + sleeping)"),
    (48, "Run_queue", "MGPV", "u32", "Total number of active tasks+tasklets in the current worker process"),
    (49, "Idle_pct", "MaPV", "u32", "Percentage of last second spent waiting in the current worker thread"),
    (50, "node", "COSV", "str", "Node name (global.node)"),
    (51, "description", "COSV", "str", "Node description (global.description)"),
    (52, "Stopping", "MGPV", "u32", "1 if the worker process is currently stopping, otherwise zero"),
    (53, "Jobs", "MGPV", "u32", "Current number of active jobs on the current worker process (frontend connections, master connections, listeners)"),
    (54, "Unstoppable Jobs", "MGPV", "u32", "Current number of unstoppable jobs on the current worker process (master connections)"),
    (55, "Listeners", "MGPV", "u32", "Current number of active listeners on the current worker process"),
    (56, "ActivePeers", "MGPV", "u32", "Current number of verified active peers connections on the current worker process"),
    (57, "ConnectedPeers", "MGPV", "u32", "Current number of peers having passed the connection step on the current worker process"),
    (58, "DroppedLogs", "MGPV", "u32", "Total number of dropped logs for current worker process since started"),
    (59, "BusyPolling", "MGPV", "u32", "1 if busy-polling is currently in use on the worker process, otherwise zero (config.busy-polling)"),
    (60, "FailedResolutions", "MGPV", "u32", "Total number of failed DNS resolutions in current worker process since started"),
    (61, "TotalBytesOut", "MGPV", "u64", "Total number of bytes emitted by current worker process since started"),
    (62, "TotalSplicedBytesOut", "MGPV", "u64", "Total number of bytes emitted by current worker process through a kernel pipe since started"),
    (63, "BytesOutRate", "MRPV", "u64", "Number of bytes emitted by current worker process over the last second"),
    (64, "DebugCommandsIssued", "MGPV", "u32", "Number of debug commands issued on this process (anything > 0 is unsafe)"),
    (65, "CumRecvLogs", "MCPV", "u32", "Total number of log messages received by log-forwarding listeners on this worker process since started"),
    (66, "Build info", "POSV", "str", "Build info"),
    (67, "Memmax_bytes", "CLPV", "u32", "Worker process's hard limit on memory usage in bytes (-m on command line)"),
    (68, "PoolAlloc_bytes", "MGPV", "u64", "Amount of memory allocated in pools (in bytes)"),
    (69, "PoolUsed_bytes", "MGPV", "u64", "Amount of pool memory currently used (in bytes)"),
    (70, "Start_time_sec", "MDPV", "u32", "Start time in seconds"),
    (71, "Tainted", "SGPV", "str", "Experimental features used"),
    (72, "TotalWarnings", "MCPV", "u32", "Total warnings issued"),
    (73, "MaxconnReached", "MCPV", "u32", "Number of times an accepted connection resulted in Maxconn being reached"),
    (74, "BootTime_ms", "MDPV", "u32", "How long ago it took to parse and process the config before being ready (milliseconds)"),
    (75, "Niced_tasks", "MGPV", "u32", "Total number of active tasks+tasklets in the current worker process (Run_queue) that are niced"),
    (76, "CurrStreams", "MGPV", "u64", "Current number of streams on this worker process"),
    (77, "CumStreams", "MGPV", "u64", "Total number of streams created on this worker process since started"),
    (78, "BlockedTrafficWarnings", "MGPV", "u32", "Total number of warnings issued about traffic being blocked by too slow a task"),
    (79, "PatternsAdded", "MGPV", "u64", "Total number of patterns added (acl/map entries)"),
    (80, "PatternsFreed", "MGPV", "u64", "Total number of patterns freed (acl/map entries)"),
    (81, "NbThreadGroups", "CGSV", "u32", "Number of started thread groups (global.thread-groups)"),
    (82, "Master_id", "COSV", "str", "Unique identifier of the master process, preserved across reloads (master-worker mode only)"),
    (83, "Worker_id", "COSV", "str", "Unique identifier of this worker process, renewed on each reload unless set with global 'worker-id'"),
    (84, "FipsMode", "SGPV", "u32", "1 if the loaded SSL library is currently running in FIPS mode, otherwise zero"),
];

/// Tags, type and description of a `show stat` field. `HAProxy` tags three fields
/// differently on a backend; [`emit_stat_row`] applies that to `tags`.
fn stat_tags(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    STAT_TAGS.iter().find(|(n, _, _, _)| *n == name).map(|(_, tags, ty, desc)| (*tags, *ty, *desc))
}

fn origin_name(c: u8) -> &'static str {
    match c {
        b'M' => "Metric",
        b'S' => "Status",
        b'K' => "Key",
        b'C' => "Config",
        _ => "Product",
    }
}

fn nature_name(c: u8) -> &'static str {
    match c {
        b'G' => "Gauge",
        b'L' => "Limit",
        b'M' => "Max",
        b'R' => "Rate",
        b'C' => "Counter",
        b'D' => "Duration",
        b'A' => "Age",
        b'N' => "Name",
        b'O' => "Output",
        _ => "Avg",
    }
}

fn scope_name(c: u8) -> &'static str {
    match c {
        // Every tag in `STAT_TAGS` / `INFO_TAGS` is Process or Service
        // (`every_tag_letter_is_named`).
        b'P' => "Process",
        _ => "Service",
    }
}

fn json_escape(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `"tags":{...},"value":{...}` of one field.
fn json_tags_value(out: &mut String, tags: &str, ty: &str, value: &str) {
    let t = tags.as_bytes();
    out.push_str(&format!(
        "\"tags\":{{\"origin\":\"{}\",\"nature\":\"{}\",\"scope\":\"{}\"}},\"value\":{{\"type\":\"{ty}\",\"value\":",
        origin_name(t[0]),
        nature_name(t[1]),
        scope_name(t[2])
    ));
    if ty == "str" {
        json_escape(out, value);
    } else {
        out.push_str(value);
    }
    out.push_str("}}");
}

/// Appends one `show stat` row as `typed` lines or as one JSON array. `fields` is the CSV
/// row in `STAT_FIELDS` order; an empty column is left out, as HAProxy leaves out a field
/// that does not apply to the object.
pub(crate) fn emit_stat_row(out: &mut String, fields: &[String], fmt: StatFormat, desc: bool) {
    let col = |name: &str| STAT_FIELDS.iter().position(|f| *f == name).and_then(|i| fields.get(i)).map_or("", String::as_str);
    // `stats.rs` writes frontend (0), backend (1), server (2) and listener (3,
    // `option socket-stats`) rows; the object letter and name follow the type.
    let (obj, obj_name) = match col("type") {
        "0" => ('F', "Frontend"),
        "2" => ('S', "Server"),
        "3" => ('L', "Listener"),
        _ => ('B', "Backend"),
    };
    let (iid, sid) = (col("iid"), col("sid"));
    let mut first = true;
    if fmt == StatFormat::Json {
        if !out.is_empty() {
            out.push(',');
        }
        out.push('[');
    }
    for (i, name) in STAT_FIELDS.iter().enumerate() {
        let value = fields.get(i).map_or("", String::as_str);
        if value.is_empty() || *name == "-" {
            continue;
        }
        let Some((tags0, ty, fdesc)) = stat_tags(name) else { continue };
        // `HAProxy` tags three fields differently on a backend (`stats_dump_fields_typed`):
        // `rate_max`, `act` and `bck` are the backend's own gauges, not the servers'.
        let mut tags = [0u8; 4];
        tags.copy_from_slice(tags0.as_bytes());
        if obj == 'B' && matches!(*name, "rate_max" | "act" | "bck") {
            tags[0] = b'M';
            tags[1] = b'G';
        }
        let tags = std::str::from_utf8(&tags).expect("stat tags are ASCII");
        // The `-` separator after column 118 is not a field: later ones shift down by one.
        let pos = if i > 119 { i - 1 } else { i };
        if fmt == StatFormat::Typed {
            out.push_str(&format!("{obj}.{iid}.{sid}.{pos}.{name}.1:{tags}:{ty}:{value}"));
            // `STAT_F_SHOW_FDESC`: the description after the value, `typed` only.
            if desc {
                out.push_str(":\"");
                out.push_str(fdesc);
                out.push('"');
            }
            out.push('\n');
        } else {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(&format!(
                "{{\"objType\":\"{obj_name}\",\"proxyId\":{iid},\"id\":{sid},\"field\":{{\"pos\":{pos},\"name\":\"{name}\"}},\"processNum\":1,"
            ));
            json_tags_value(out, &tags, ty, value);
        }
    }
    if fmt == StatFormat::Json {
        out.push(']');
    }
}

/// `show info`, from its `(name, value)` pairs in HAProxy's order. With `desc`, the
/// `STAT_F_SHOW_FDESC` suffix `:"<desc>"` goes after the value, plain and `typed` only.
pub(crate) fn render_info(pairs: &[(&str, String)], fmt: StatFormat, desc: bool) -> String {
    let mut out = String::new();
    if fmt == StatFormat::Json {
        out.push('[');
    }
    let mut first = true;
    for (name, value) in pairs {
        match fmt {
            StatFormat::Csv => {
                out.push_str(&format!("{name}: {value}"));
                if desc {
                    if let Some((_, _, _, _, fdesc)) = INFO_TAGS.iter().find(|(_, n, _, _, _)| n == name) {
                        out.push_str(":\"");
                        out.push_str(fdesc);
                        out.push('"');
                    }
                }
                out.push('\n');
            }
            StatFormat::Typed | StatFormat::Json => {
                let Some((pos, _, tags, ty, fdesc)) = INFO_TAGS.iter().find(|(_, n, _, _, _)| n == name) else { continue };
                if fmt == StatFormat::Typed {
                    out.push_str(&format!("{pos}.{name}.1:{tags}:{ty}:{value}"));
                    if desc {
                        out.push_str(":\"");
                        out.push_str(fdesc);
                        out.push('"');
                    }
                    out.push('\n');
                } else {
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    out.push_str(&format!("{{\"field\":{{\"pos\":{pos},\"name\":\"{name}\"}},\"processNum\":1,"));
                    json_tags_value(&mut out, tags, ty, value);
                }
            }
        }
    }
    if fmt == StatFormat::Json {
        out.push_str("]\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every column `stats.rs` sets by name has tags: a row would otherwise lose it silently.
    #[test]
    fn every_column_stats_rs_sets_has_tags() {
        let src = include_str!("stats.rs");
        for chunk in src.split("r.set(\"").skip(1) {
            let name = chunk.split('"').next().unwrap();
            assert!(STAT_TAGS.iter().any(|(n, _, _, _)| *n == name), "{name} has no entry in STAT_TAGS");
        }
    }

    /// `nature_name` and `scope_name` name only the letters the tables use; a new letter
    /// must be added to them, not printed as the default.
    #[test]
    fn every_tag_letter_is_named() {
        let tags = STAT_TAGS.iter().map(|(_, t, _, _)| *t).chain(INFO_TAGS.iter().map(|(_, _, t, _, _)| *t));
        for t in tags {
            let b = t.as_bytes();
            assert!(b"GLMRCDANOa".contains(&b[1]), "nature of {t}");
            assert!(b"PS".contains(&b[2]), "scope of {t}");
        }
    }

    /// No field Alcyon prints can hold these characters today (proxy and server names are
    /// checked at load); a string value is still escaped as JSON (RFC 8259) would have it.
    #[test]
    fn a_json_string_value_is_escaped() {
        let mut out = String::new();
        json_escape(&mut out, "q\"b\\c\nd\re\tf\u{1}g");
        assert_eq!(out, r#""q\"b\\c\nd\re\tf\u0001g""#);
    }

    /// Every column of the `show stat` CSV header carries a `stat_cols_px` row, so a field
    /// Alcyon ever fills keeps HAProxy's tags, type and description.
    #[test]
    fn stat_table_covers_every_csv_column() {
        for name in STAT_FIELDS {
            if name == "-" {
                continue; // the end-of-static-fields marker, not a field
            }
            assert!(stat_tags(name).is_some(), "{name} has no entry in STAT_TAGS");
        }
        // `throttle` is filled by `mkf_u32(FN_AVG)`, `agent_code` by `mkf_u32(FN_OUTPUT)`
        // and `src_ilim` by `mkf_u32(FO_CONFIG|FN_LIMIT)` (stats-proxy.c).
        assert_eq!(
            stat_tags("throttle").unwrap(),
            ("MaPV", "u32", "Throttling ratio applied to a server's maxconn and weight during the slowstart period (0 to 100%)")
        );
        assert_eq!(
            stat_tags("agent_code").unwrap(),
            ("MOPV", "u32", "Status code reported by the latest server agent check")
        );
        assert_eq!(
            stat_tags("src_ilim").unwrap(),
            ("CLPV", "u32", "Limit on the number of available idle connections on this server (server 'pool_max_conn' directive)")
        );
    }

    #[test]
    fn backend_tags_differ_for_three_fields() {
        // The table carries the server tags; `emit_stat_row`'s backend override moves
        // `rate_max`, `act` and `bck` to the backend's own gauges.
        assert_eq!(stat_tags("act").unwrap().0, "SGPV");
        assert_eq!(stat_tags("rate_max").unwrap().0, "MMPV");
        let mut fields = vec![String::new(); STAT_FIELDS.len()];
        for (name, value) in [("type", "1"), ("iid", "2"), ("sid", "-1"), ("act", "3"), ("bck", "0"), ("rate_max", "4")] {
            fields[STAT_FIELDS.iter().position(|f| *f == name).unwrap()] = value.to_string();
        }
        let mut out = String::new();
        emit_stat_row(&mut out, &fields, StatFormat::Typed, false);
        assert!(out.contains(".act.1:MGPV:u32:3"), "{out}");
        assert!(out.contains(".bck.1:MGPV:u32:0"), "{out}");
        assert!(out.contains(".rate_max.1:MGPV:u32:4"), "{out}");
    }
}
