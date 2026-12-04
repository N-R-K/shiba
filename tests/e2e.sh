#!/bin/sh
set -eu

fail() {
	echo "FAIL e2e: $1"
	for f in "$tmp/acct.log" "$tmp/maddy.log" "$tmp/shiba.log" "$tmp/mbsync.log"; do
		if [ -f "$f" ]; then
			echo "== $f =="
			cat "$f" || :
		fi
	done
	exit 1
}

skip() {
	echo "SKIP e2e: $1"
	exit 0
}

for tool in mbsync busybox mount umount pivot_root zstd tar openssl python3 curl sha256sum mktemp grep cut wc ldd head uname; do
	command -v "$tool" >/dev/null 2>&1 || { echo "FAIL e2e: missing prerequisite '$tool'"; exit 1; }
done
[ -x ./shiba-debug ] || { echo "FAIL e2e: ./shiba-debug is missing; build it first"; exit 1; }
command -v unshare >/dev/null 2>&1 || skip "unshare is not installed"
unshare -r -m true >/dev/null 2>&1 || skip "unshare -r -m is not permitted here"
real_mbsync=$(command -v mbsync)
busybox=$(command -v busybox)
loader=$(LC_ALL=C ldd "$busybox" 2>/dev/null | grep -o '/[^ ]*ld-musl[^ ]*\.so[^ ]*' | head -n 1 || :)
[ -n "$loader" ] && [ -f "$loader" ] || skip "busybox at $busybox has no usable musl loader"

tmp=$(mktemp -d) || { echo "FAIL e2e: cannot create a temporary directory"; exit 1; }
maddy_pid=
shiba_pid=
cleanup() {
	for p in "$shiba_pid" "$maddy_pid"; do
		if [ -n "$p" ]; then
			kill "$p" 2>/dev/null || :
			wait "$p" 2>/dev/null || :
		fi
	done
	rm -rf "$tmp"
}
trap cleanup EXIT

free_port() {
	python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

cat > "$tmp/send.py" <<'PY'
import smtplib
import sys
from email.message import EmailMessage

msg = EmailMessage()
msg['From'] = 'test@example.org'
msg['To'] = 'test@example.org'
msg['Subject'] = 'shiba-e2e'
msg.set_content(sys.argv[2])
with smtplib.SMTP('127.0.0.1', int(sys.argv[1]), timeout=5) as smtp:
    smtp.send_message(msg)
PY

arch=$(uname -m)
case "$arch" in
	x86_64) hash=71774e8cf8cd205cb6887c2cfb82933aaf4ab9201da4db62c58f530df179e28c ;;
	*) skip "no pinned maddy archive for architecture $arch" ;;
esac
name=maddy-0.9.8-$arch-linux-musl.tar.zst
url=https://github.com/foxcpp/maddy/releases/download/v0.9.8/$name
cache=${XDG_CACHE_HOME:-$HOME/.cache}/shiba/0.9.8
archive=$cache/$name
mkdir -p "$cache"
if [ -f "$archive" ]; then
	got=$(sha256sum "$archive" | cut -d' ' -f1)
	[ "$got" = "$hash" ] || fail "cached maddy archive has hash $got, want $hash"
else
	curl -fsSL -o "$tmp/$name" "$url" || fail "cannot download maddy from $url"
	got=$(sha256sum "$tmp/$name" | cut -d' ' -f1)
	[ "$got" = "$hash" ] || fail "downloaded maddy archive has hash $got, want $hash"
	mv "$tmp/$name" "$archive" || fail "cannot cache the maddy archive"
fi

imap=; smtp=;
root=$tmp/root
mkdir -p "$root/bin" "$root/etc" "$root/certs" "$root/state" "$root/run" "$root/dev" \
	"$root/oldroot" "$root/lib" "$tmp/bin" "$tmp/certs" "$tmp/src" "$tmp/lock" \
	"$tmp/xdg-state" \
	"$tmp/maildir/INBOX/new" "$tmp/maildir/INBOX/cur" "$tmp/maildir/INBOX/tmp"
[ -f /etc/resolv.conf ] || skip "no /etc/resolv.conf to stage in the sandbox"
cp /etc/resolv.conf "$root/etc/resolv.conf" || fail "cannot copy resolv.conf into the sandbox"

zstd -dc "$archive" | tar -xf - -C "$tmp/src" || fail "cannot extract the maddy archive"
maddy_bin=
for candidate in "$tmp/src"/*/maddy; do
	if [ -x "$candidate" ]; then maddy_bin=$candidate; fi
done
[ -n "$maddy_bin" ] || fail "the maddy archive has no maddy binary"
chmod +x "$maddy_bin"
cp "$maddy_bin" "$root/bin/maddy" || fail "cannot stage the maddy binary"
# umount runs after pivot_root, so its busybox binary and loader must live in the new root.
cp "$busybox" "$root/bin/busybox" || fail "cannot stage busybox"
loader_dir=${loader%/*}
mkdir -p "$root$loader_dir"
cp "$loader" "$root$loader" || fail "cannot stage the musl loader"
ln -s busybox "$root/bin/umount"
ln -s busybox "$root/bin/mount"

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -keyout "$tmp/certs/ca.key" \
	-out "$tmp/certs/ca.pem" -subj '/CN=shiba-e2e CA' >/dev/null 2>&1 || fail "cannot create the CA certificate"
# isync 1.5.1 checks the CN when connecting by IP; the SAN alone is not enough.
openssl req -newkey rsa:2048 -nodes -days 1 -keyout "$tmp/certs/server.key" \
	-out "$tmp/certs/server.csr" -subj '/CN=127.0.0.1' >/dev/null 2>&1 || fail "cannot create the server key"
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' > "$tmp/certs/ext"
openssl x509 -req -in "$tmp/certs/server.csr" -CA "$tmp/certs/ca.pem" \
	-CAkey "$tmp/certs/ca.key" -CAcreateserial -days 1 -extfile "$tmp/certs/ext" \
	-out "$tmp/certs/server.pem" >/dev/null 2>&1 || fail "cannot sign the server certificate"
cp "$tmp/certs/server.pem" "$tmp/certs/server.key" "$tmp/certs/ca.pem" "$root/certs/"

write_conf() {
	cat > "$tmp/maddy.conf" <<EOF
state_dir /state
runtime_dir /run
hostname localhost
tls file /certs/server.pem /certs/server.key
auth.pass_table local_authdb {
	table static {
		entry "test@example.org" "bcrypt:\$2a\$10\$E.AuCH3oYbaRrETXfXwc0.4jRAQBbanpZiCfudsJz9bHzLr/qj6ti"
	}
}
storage.imapsql local_mailboxes {
	driver sqlite3
	dsn imapsql.db
}
smtp tcp://127.0.0.1:$smtp {
	hostname localhost
	rdns_lookup no
	destination example.org {
		deliver_to &local_mailboxes
	}
	default_destination {
		reject
	}
}
imap tls://127.0.0.1:$imap {
	auth &local_authdb
	storage &local_mailboxes
}
EOF
	cp "$tmp/maddy.conf" "$root/etc/maddy.conf"
}

cat > "$tmp/sandbox.sh" <<'EOF'
#!/bin/sh
set -eu
root=$1
shift
for f in null urandom zero; do : > "$root/dev/$f"; done
mount --bind "$root" "$root"
mount --make-rprivate /
cd "$root"
mkdir -p oldroot
pivot_root . oldroot
for f in null urandom zero; do /bin/mount --bind "/oldroot/dev/$f" "/dev/$f"; done
/bin/umount -l /oldroot
exec /bin/maddy -config /etc/maddy.conf "$@"
EOF
chmod +x "$tmp/sandbox.sh"

i=0
ready=0
while [ $i -lt 5 ] && [ $ready -ne 1 ]; do
	imap=$(free_port)
	smtp=$(free_port)
	[ "$imap" != "$smtp" ] || { i=$((i + 1)); continue; }
	write_conf
	rm -rf "$root/state"; mkdir -p "$root/state"
	unshare -r -m "$tmp/sandbox.sh" "$root" imap-acct create test@example.org \
		>"$tmp/acct.log" 2>&1 || { i=$((i + 1)); continue; }
	unshare -r -m "$tmp/sandbox.sh" "$root" run >"$tmp/maddy.log" 2>&1 &
	maddy_pid=$!
	j=0
	while [ $j -lt 100 ]; do
		if python3 "$tmp/send.py" "$smtp" "shiba-e2e-ready-$$" >/dev/null 2>&1; then
			ready=1
			break
		fi
		kill -0 "$maddy_pid" 2>/dev/null || break
		j=$((j + 1))
		sleep 0.1
	done
	if [ "$ready" -ne 1 ]; then
		kill "$maddy_pid" 2>/dev/null || :
		wait "$maddy_pid" 2>/dev/null || :
		maddy_pid=
		i=$((i + 1))
	fi
done
[ "$ready" = 1 ] || fail "maddy did not become ready"

printf '123\n' > "$tmp/pass"
cat > "$tmp/mbsyncrc" <<EOF
IMAPAccount test
Host 127.0.0.1
Port $imap
User test@example.org
PassCmd "cat $tmp/pass"
TLSType IMAPS
TLSVersions +1.2 +1.3
SystemCertificates no
CertificateFile $tmp/certs/ca.pem

IMAPStore remote
Account test

MaildirStore local
Path $tmp/maildir/
Inbox $tmp/maildir/INBOX

Channel test
Far :remote:INBOX
Near :local:INBOX
Create Near
Sync PullNew
EOF

cat > "$tmp/bin/mbsync" <<EOF
#!/bin/sh
for a in "\$@"; do printf '%s\n' "\$a" >> "\$SHIBA_TEST_MBSYNC_LOG"; done
printf -- '--\n' >> "\$SHIBA_TEST_MBSYNC_LOG"
exec "$real_mbsync" "\$@"
EOF
chmod +x "$tmp/bin/mbsync"

cat > "$tmp/shiba.ini" <<EOF
[target:test]
host = 127.0.0.1
port = $imap
user = test@example.org
password_file = $tmp/pass
maildir = $tmp/maildir
ca_file = $tmp/certs/ca.pem
mbsync_config = $tmp/mbsyncrc
mbsync_channel = test
lock_dir = $tmp/lock
debounce = 100ms
debounce_max = 100ms
cooldown = 100ms
retry_backoff = 100ms
safety_net_interval = 60
mbsync_timeout = 30
EOF


# maddy gives a mailbox its UIDVALIDITY when the first message arrives.
prime="shiba-e2e-prime-$$"
python3 "$tmp/send.py" "$smtp" "$prime" || fail "cannot deliver the priming message over SMTP"
: > "$tmp/mbsync.log"
HOME="$tmp" XDG_STATE_HOME="$tmp/xdg-state" PATH="$tmp/bin:$PATH" \
	SHIBA_TEST_MBSYNC_LOG="$tmp/mbsync.log" \
	./shiba-debug -C "$tmp/shiba.ini" test >"$tmp/shiba.log" 2>&1 &
shiba_pid=$!
i=0
started=0
while [ $i -lt 100 ]; do
	if grep -Fq 'watching channel `test`' "$tmp/shiba.log"; then
		started=1
		break
	fi
	kill -0 "$shiba_pid" 2>/dev/null || break
	i=$((i + 1))
	sleep 0.1
done
[ "$started" = 1 ] || fail "shiba did not start"

i=0
primed=0
while [ $i -lt 200 ]; do
	if grep -RFq "$prime" "$tmp/maildir/INBOX/new" "$tmp/maildir/INBOX/cur" 2>/dev/null; then
		primed=1
		break
	fi
	i=$((i + 1))
	sleep 0.1
done
[ "$primed" = 1 ] || fail "the priming message never reached the Maildir"
: > "$tmp/mbsync.log"

marker="shiba-e2e-$$"
python3 "$tmp/send.py" "$smtp" "$marker" || fail "cannot deliver the message over SMTP"

i=0
synced=0
delivered=0
while [ $i -lt 200 ]; do
	if [ "$synced" = 0 ] && grep -Fq "$tmp/mbsyncrc" "$tmp/mbsync.log"; then
		synced=1
	fi
	if [ "$delivered" = 0 ] && grep -RFq "$marker" "$tmp/maildir/INBOX/new" "$tmp/maildir/INBOX/cur" 2>/dev/null; then
		delivered=1
	fi
	[ "$synced" = 1 ] && [ "$delivered" = 1 ] && break
	i=$((i + 1))
	sleep 0.1
done
[ "$synced" = 1 ] || fail "shiba did not run mbsync after the IMAP delivery"
[ "$delivered" = 1 ] || fail "the delivered message never reached the Maildir"

: > "$tmp/mbsync.log"
stable=0
i=0
while [ $i -lt 1000 ]; do
	before=$(wc -c < "$tmp/mbsync.log")
	sleep 0.1
	after=$(wc -c < "$tmp/mbsync.log")
	if [ "$before" = "$after" ]; then stable=$((stable + 1)); else stable=0; fi
	[ "$stable" -ge 5 ] && break
	i=$((i + 1))
done
# five 0.1s samples outlast the 100ms debounce/cooldown timers
[ "$stable" -ge 5 ] || fail "mbsync did not settle before the local change"
: > "$tmp/mbsync.log"
printf '%s local\n' "$marker" > "$tmp/maildir/INBOX/new/shiba-e2e-local.$$"
i=0
triggered=0
while [ $i -lt 100 ]; do
	if grep -Fq "$tmp/mbsyncrc" "$tmp/mbsync.log"; then
		triggered=1
		break
	fi
	i=$((i + 1))
	sleep 0.1
done
[ "$triggered" = 1 ] || fail "shiba did not run mbsync after the local Maildir change"

kill -TERM "$shiba_pid"
status=0
wait "$shiba_pid" || status=$?
shiba_pid=
[ "$status" = 143 ] || fail "shiba exited with $status on SIGTERM, want 143"
