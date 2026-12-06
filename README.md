php-ssl-agent is a http API that accepts 2 parameters, hostname and port and does and SSL scan and tries to fetch certificate and returns result bach to main php-ssl instance.

Example call from main instance to agent:
```
[root@php-ssl /usr/local/www] curl http://php-ssl-agent.mydomain.com/google.com/443/
{
   "code" : 200,
   "result" : {
      "certificate" : "-----BEGIN CERTIFICATE-----\n REDACTED \n-----END CERTIFICATE-----",
      "chain" : "-----BEGIN CERTIFICATE-----\n REDACTED \n-----END CERTIFICATE-----",
      "created" : "2024-04-05 07:24:28",
      "expires" : "2024-05-27 06:35:49",
      "ip" : "142.251.208.142",
      "kex_group" : "X25519MLKEM768",
      "kex_pq" : 1,
      "port" : "443",
      "serial" : "0x9BD38B8CA681AB151096F2CF1FC71615",
      "success" : true,
      "tls_proto" : "TLSv1.3"
   },
   "success" : true,
   "time" : "0.046 s",
   "version" : "0.9"
}


[root@php-ssl /usr/local/www] curl http://php-ssl-agent.mydomain.com/google1.com/443/
{
   "code" : 500,
   "result" : {
      "code" : 500,
      "error" : "php_network_getaddresses: getaddrinfo for google1.com failed: Address family for hostname not supported",
      "ip" : "google1.com",
      "success" : false
   },
   "success" : false,
   "time" : "0.083 s",
   "version" : "0.9"
}
```

Result fields:

| field | description |
|-------|-------------|
| `serial`, `certificate`, `chain`, `expires`, `created`, `ip`, `port` | fetched certificate and connection data |
| `tls_proto` | negotiated TLS version, e.g. `TLSv1.3` |
| `kex_group` | negotiated key exchange group, e.g. `X25519MLKEM768` (post-quantum hybrid), `X25519`, `ECDH prime256v1`. `null` if it could not be probed (version 0.8+) |
| `kex_pq` | `1` = post-quantum (ML-KEM) key exchange, `0` = classical, `null` = unknown (version 0.8+) |
| `kex_error` | only present when `kex_group` is `null`: reason, e.g. `openssl 3.2 is older than 3.5 (needs ML-KEM support)` (version 0.9+) |
| `version` (top level) | agent version |

Example when the key exchange could not be probed (agent host has no OpenSSL 3.5+):
```
[root@php-ssl /usr/local/www] curl http://php-ssl-agent.mydomain.com/google.com/443/
{
   "code" : 200,
   "result" : {
      "certificate" : "-----BEGIN CERTIFICATE-----\n REDACTED \n-----END CERTIFICATE-----",
      "chain" : "-----BEGIN CERTIFICATE-----\n REDACTED \n-----END CERTIFICATE-----",
      "created" : "2026-12-06 14:32:00",
      "expires" : "2027-02-02 00:47:08",
      "ip" : "142.251.208.142",
      "kex_error" : "openssl 3.2 is older than 3.5 (needs ML-KEM support)",
      "kex_group" : null,
      "kex_pq" : null,
      "port" : "443",
      "serial" : "0x9BD38B8CA681AB151096F2CF1FC71615",
      "success" : true,
      "tls_proto" : "TLSv1.3"
   },
   "success" : true,
   "time" : "0.12 s",
   "version" : "0.9"
}
```

## required php modules
```
[root@php-ssl-agent /usr/local/etc/nginx] % php -m
[PHP Modules]
Core
ctype
curl
date
filter
hash
json
openssl
pcre
posix
random
Reflection
SPL
standard
```

## optional: post-quantum key exchange check (version 0.8+, `kex_error` 0.9+)

After a successful scan the agent probes the TLS key exchange with `openssl s_client` and adds `kex_group` (e.g. `X25519MLKEM768`) and `kex_pq` (1 = hybrid ML-KEM, 0 = classical) to the result. This needs:

- the `openssl` binary version **3.5 or newer** in the PATH of the PHP user (`openssl version`)
- PHP function `proc_open` and `shell_exec` not disabled

Without them both fields are `null` and the scan works as before; the response then also contains `kex_error` with the reason (for example `openssl 3.2 is older than 3.5`). Check with `curl http://<agent>/<host>/443/`.

## nginx configuration

Sample nginx config:
```
[root@php-ssl-agent /usr/local/etc/nginx] % more nginx.conf
http {
    include       mime.types;
    default_type  application/octet-stream;

    # logi
    access_log  /var/log/nginx/www.access.log;
    error_log  /var/log/nginx/www.error.log;

    sendfile        on;
    #tcp_nopush     on;

    keepalive_timeout  65;

    gzip  on;

    # hide version
    server_tokens off;

    server {
        listen       80;
        server_name  _;

        root   /var/www;

        location / {
            # ACL - permit only master instance
            allow 172.17.128.111/32;
            deny all;

            try_files $uri $uri/ /index.php;
            index  index.php;
        }

        error_page 404 /index.php?app=error&page=404;

        # php-fpm
        location ~ \.php$ {
            fastcgi_pass   unix:/var/run/php-fpm.socket;
            fastcgi_index  index.php;
            try_files      $uri $uri/ index.php = 404;
            include        fastcgi_params;
        }
    }
}
```

fastcgi_params:
```
[root@php-ssl-agent /usr/local/etc/nginx] % more fastcgi_params

fastcgi_param  QUERY_STRING       $query_string;
fastcgi_param  REQUEST_METHOD     $request_method;
fastcgi_param  CONTENT_TYPE       $content_type;
fastcgi_param  CONTENT_LENGTH     $content_length;

fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;
fastcgi_param  SCRIPT_NAME        $fastcgi_script_name;
fastcgi_param  REQUEST_URI        $request_uri;
fastcgi_param  DOCUMENT_URI       $document_uri;
fastcgi_param  DOCUMENT_ROOT      $document_root;
fastcgi_param  SERVER_PROTOCOL    $server_protocol;
fastcgi_param  REQUEST_SCHEME     $scheme;
fastcgi_param  HTTPS              $https if_not_empty;

fastcgi_param  GATEWAY_INTERFACE  CGI/1.1;
fastcgi_param  SERVER_SOFTWARE    nginx/$nginx_version;

fastcgi_param  REMOTE_ADDR        $remote_addr;
fastcgi_param  REMOTE_PORT        $remote_port;
fastcgi_param  SERVER_ADDR        $server_addr;
fastcgi_param  SERVER_PORT        $server_port;
fastcgi_param  SERVER_NAME        $server_name;

```

## php-fpm configuration (filtered, relevant part only)
```
[root@php-ssl-agent /usr/local/etc/php-fpm.d] % more www.conf
; Unix user/group of the child processes. 
user = www
group = www

; The address on which to accept FastCGI requests.
listen = /var/run/php-fpm.socket

; Set permissions for unix socket
listen.owner = www
listen.group = www

; The number of child processes to be created when pm is set to 'static' and the
; maximum number of child processes when pm is set to 'dynamic' or 'ondemand'.
pm.max_children = 64

; The number of child processes created on startup.
pm.start_servers = 32

; The desired minimum number of idle server processes.
pm.min_spare_servers = 32

; The desired maximum number of idle server processes.
pm.max_spare_servers = 32

; The access log file
access.log = /var/log/$pool.access.log

; Redirect worker stdout and stderr into main error log.
catch_workers_output = yes

; Additional php.ini defines, specific to this pool of workers.
php_flag[display_errors] = on
php_admin_value[error_log] = /var/log/fpm-php.www.log
php_admin_flag[log_errors] = on
```
