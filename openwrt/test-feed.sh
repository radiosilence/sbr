#!/bin/sh
# Installs sbr from a feed the way site/public/openwrt/ does, inside an OpenWrt
# image (24.10 for opkg, 25.12 for apk), checks the binary runs, the service
# is enabled and it limits SSH channels on a small router, then removes it.
#
#   test-feed.sh opkg|apk FEED_URL PUBLIC_KEY
set -eu

format=$1
feed=$2
public_key=$3

# The image has not booted, so nothing has created the runtime directories.
mkdir -p /var/lock /var/run

case $format in
opkg)
	opkg-key add "$public_key"
	echo "src/gz sbr $feed" >> /etc/opkg/customfeeds.conf
	opkg update
	opkg install sbr
	;;
apk)
	cp "$public_key" /etc/apk/keys/sbr.pem
	echo "$feed/packages.adb" >> /etc/apk/repositories.d/customfeeds.list
	apk update
	apk add sbr
	;;
esac

sbr version
[ -x /etc/init.d/sbr ]
ls /etc/rc.d/S*sbr > /dev/null

# What the service passes to sbr on a router with $1 KiB of memory, and with
# $2 as its ssh_channels option. Anything on stderr is part of the answer.
service_env() {
	(
		. /etc/init.d/sbr
		CONFIG=/etc/init.d/sbr
		awk() { echo "$memory"; }
		uci() { echo "$option"; }
		procd_open_instance() { :; }
		procd_close_instance() { :; }
		procd_set_param() { [ "$1" != env ] || echo "$2"; }
		memory=$1 option=$2
		start_service
	) 2>&1
}
[ "$(service_env 246000 '')" = SBR_SSH_CHANNELS=256 ]
[ -z "$(service_env 497000 '')" ]
[ -z "$(service_env '' '')" ]
[ "$(service_env 246000 600)" = SBR_SSH_CHANNELS=600 ]
[ "$(service_env 497000 2000)" = SBR_SSH_CHANNELS=2000 ]

case $format in
opkg) opkg remove sbr ;;
apk) apk del sbr ;;
esac
[ ! -e /usr/bin/sbr ]
if ls /etc/rc.d/S*sbr > /dev/null 2>&1; then
	echo "the service is still enabled after removal" >&2
	exit 1
fi
echo "sbr installed from the $format feed and removed"
