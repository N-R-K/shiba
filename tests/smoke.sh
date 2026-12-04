#!/bin/sh
tmp=$(mktemp -d); daemon=; srv=; srv2=;
trap 'for p in "$daemon" "$srv" "$srv2"; do test -n "$p" && { kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; }; done; rm -rf "$tmp"' EXIT;
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP;
chmod 700 "$tmp";
printf 's3cr3t\n' > "$tmp/pass";
printf '[general]\nbogus = 1\n' > "$tmp/bad.ini";
bad=$(./shiba-debug -C "$tmp/bad.ini" t 2>&1); bad_st=$?;
miss=$(./shiba-debug -C "$tmp/missing.ini" t 2>&1); miss_st=$?;
[ "$bad_st$miss_st" = 22 ] || {
	echo "FAIL end-to-end: exits $bad_st, $miss_st, want 2, 2";
	exit 1; };
printf '[target:t]\nhost = h\nuser = u\npassword_file = %s/missing-pass\nmaildir = /m\nlock_dir = %s/lock\n' "$tmp" "$tmp" > "$tmp/passbad.ini";
passbad=$(./shiba-debug -C "$tmp/passbad.ini" t 2>&1); passbad_st=$?;
passquiet=$(./shiba-debug -C "$tmp/passbad.ini" --log-lvl=-fatal t 2>&1); passquiet_st=$?;
[ "$passbad_st$passquiet_st" = 11 ] || {
	echo "FAIL end-to-end: password exits $passbad_st, $passquiet_st, want 1, 1";
	exit 1; };
( [ -n "$passbad" ] &&
  ! echo "$passbad" | grep -Fq 's3cr3t' &&
  ! echo "$passquiet" | grep -Fq 'password file:' &&
  ! echo "$passquiet" | grep -Fq 's3cr3t' ) || {
	echo "FAIL end-to-end: the password failure log is not what it should be";
	printf '%s\n' "$passbad" "$passquiet";
	exit 1; };
mkdir -p "$tmp/maildir/new" "$tmp/maildir/cur" "$tmp/maildir/tmp" "$tmp/bin";
printf '#!/bin/sh\nfor a in "$@"; do printf "%%s\\n" "$a" >> "$MBSYNC_MARKER"; done\n: > "$MBSYNC_DONE"\n' > "$tmp/bin/mbsync";
chmod +x "$tmp/bin/mbsync";
printf '[target:t]\nhost = 127.0.0.1\nport = 1\nuser = u\npassword_file = %s/pass\nmaildir = %s/maildir\nmbsync_config = %s/watch.ini\nlock_dir = %s/lock\ndebounce = 100ms\ndebounce_max = 100ms\ncooldown = 100ms\nretry_backoff = 100ms\nsafety_net_interval = 1h\n' "$tmp" "$tmp" "$tmp" "$tmp" > "$tmp/watch.ini";
MBSYNC_MARKER="$tmp/marker" MBSYNC_DONE="$tmp/done" PATH="$tmp/bin:$PATH" ./shiba-debug -C "$tmp/watch.ini" --log-lvl debug t > "$tmp/term.log" 2>&1 &
pid=$!; daemon=$pid; i=0;
while [ $i -lt 50 ] && [ ! -f "$tmp/done" ]; do i=$((i+1)); sleep 0.1; done;
[ -f "$tmp/done" ] || {
	echo "FAIL end-to-end: no initial mbsync invocation";
	cat "$tmp/term.log"; exit 1; };
lf=$(ls "$tmp/lock");
[ -n "$lf" ] && [ "$(cat "$tmp/lock/$lf")" = t ] || {
	echo "FAIL end-to-end: the lock file does not name the channel";
	exit 1; };
: > "$tmp/marker"; rm -f "$tmp/done";
printf 'watch\n' > "$tmp/maildir/new/watch.$";
i=0;
while [ $i -lt 100 ] && [ ! -f "$tmp/done" ]; do i=$((i+1)); sleep 0.1; done;
[ -f "$tmp/done" ] || {
	echo "FAIL end-to-end: no mbsync invocation after a Maildir change";
	cat "$tmp/term.log"; exit 1; };
printf '%s\n' -q -c "$tmp/watch.ini" -- t > "$tmp/expected";
cmp -s "$tmp/expected" "$tmp/marker" || {
	echo "FAIL end-to-end: unexpected mbsync argv";
	cat "$tmp/expected" "$tmp/marker"; exit 1; };
kill -TERM $pid; wait $pid; term_st=$?; daemon=;
[ "$term_st" = 143 ] || {
	echo "FAIL end-to-end: SIGTERM exits $term_st, want 143";
	cat "$tmp/term.log"; exit 1; };
: > "$tmp/marker"; rm -f "$tmp/done";
MBSYNC_MARKER="$tmp/marker" MBSYNC_DONE="$tmp/done" PATH="$tmp/bin:$PATH" ./shiba-debug -C "$tmp/watch.ini" --log-lvl debug t > "$tmp/int.log" 2>&1 &
pid=$!; daemon=$pid; i=0;
while [ $i -lt 50 ] && [ ! -f "$tmp/done" ]; do i=$((i+1)); sleep 0.1; done;
[ -f "$tmp/done" ] || {
	echo "FAIL end-to-end: no mbsync invocation on the second start";
	cat "$tmp/int.log"; exit 1; };
kill -INT $pid; wait $pid; int_st=$?; daemon=;
[ "$int_st" = 130 ] || {
	echo "FAIL end-to-end: SIGINT exits $int_st, want 130";
	cat "$tmp/int.log"; exit 1; };
rm -rf "$tmp"; tmp=$(mktemp -d);
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'; };
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
	-keyout "$tmp/ca-key.pem" -out "$tmp/ca.pem" \
	-subj '/CN=shiba test CA' \
	-addext 'basicConstraints=critical,CA:TRUE' \
	-addext 'keyUsage=critical,keyCertSign,cRLSign' \
	>/dev/null 2>&1 || { echo "FAIL TLS: cannot create the test CA"; exit 1; };
openssl req -newkey rsa:2048 -nodes -keyout "$tmp/key.pem" \
	-out "$tmp/server.csr" -subj '/CN=localhost' >/dev/null 2>&1 || {
	echo "FAIL TLS: cannot create the server request"; exit 1; };
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$tmp/server.ext";
openssl x509 -req -in "$tmp/server.csr" -CA "$tmp/ca.pem" \
	-CAkey "$tmp/ca-key.pem" -CAcreateserial -days 1 \
	-extfile "$tmp/server.ext" -out "$tmp/cert.pem" >/dev/null 2>&1 || {
	echo "FAIL TLS: cannot sign the server certificate"; exit 1; };
openssl req -newkey rsa:2048 -nodes -keyout "$tmp/wrong-key.pem" \
	-out "$tmp/wrong.csr" -subj '/CN=wrong.example' >/dev/null 2>&1 || {
	echo "FAIL TLS: cannot create the wrong-hostname request"; exit 1; };
printf 'subjectAltName=DNS:wrong.example\n' > "$tmp/wrong.ext";
openssl x509 -req -in "$tmp/wrong.csr" -CA "$tmp/ca.pem" \
	-CAkey "$tmp/ca-key.pem" -CAcreateserial -days 1 \
	-extfile "$tmp/wrong.ext" -out "$tmp/wrong.pem" >/dev/null 2>&1 || {
	echo "FAIL TLS: cannot sign the wrong-hostname certificate"; exit 1; };
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
	-keyout "$tmp/badca-key.pem" -out "$tmp/badca.pem" \
	-subj '/CN=not-localhost' >/dev/null 2>&1 || {
	echo "FAIL TLS: cannot create the wrong CA"; exit 1; };
tries=0; ok=0;
while [ $tries -lt 5 ] && [ $ok -ne 1 ]; do
	port=$(free_port);
	openssl s_server -quiet -www -accept "$port" -cert "$tmp/cert.pem" \
		-key "$tmp/key.pem" >"$tmp/server.log" 2>&1 &
	srv=$!; i=0;
	while [ $i -lt 50 ]; do
		if ./tests/tls-test localhost "$port" "$tmp/ca.pem" ok \
			>"$tmp/ok.log" 2>&1; then ok=1; break; fi;
		kill -0 "$srv" 2>/dev/null || break;
		i=$((i+1)); sleep 0.1; done;
	if [ $ok -ne 1 ]; then
		kill "$srv" 2>/dev/null || :; wait "$srv" 2>/dev/null || :; srv=;
		tries=$((tries+1));
	fi;
done;
[ "$ok" = 1 ] || {
	echo "FAIL TLS: the local server did not answer";
	cat "$tmp/server.log" "$tmp/ok.log"; exit 1; };
./tests/tls-test localhost "$port" "$tmp/badca.pem" fail || exit 1;
./tests/tls-test localhost "$port" "$tmp/badca.pem" fail-imap || exit 1;
tries=0; ok2=0;
while [ $tries -lt 5 ] && [ $ok2 -ne 1 ]; do
	port2=$(free_port);
	openssl s_server -quiet -www -accept "$port2" -cert "$tmp/wrong.pem" \
		-key "$tmp/wrong-key.pem" >"$tmp/wrong-server.log" 2>&1 &
	srv2=$!; i=0;
	while [ $i -lt 50 ]; do
		if ./tests/tls-test localhost "$port2" "$tmp/ca.pem" fail-hostname \
			>"$tmp/wrong.log" 2>&1; then ok2=1; break; fi;
		kill -0 "$srv2" 2>/dev/null || break;
		i=$((i+1)); sleep 0.1; done;
	if [ $ok2 -ne 1 ]; then
		kill "$srv2" 2>/dev/null || :; wait "$srv2" 2>/dev/null || :; srv2=;
		tries=$((tries+1));
	fi;
done;
[ "$ok2" = 1 ] || {
	echo "FAIL TLS: a wrong-hostname certificate was accepted";
	cat "$tmp/wrong-server.log" "$tmp/wrong.log"; exit 1; };
