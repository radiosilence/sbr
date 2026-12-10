#!/bin/sh
# Builds sbr's OpenWrt packages, with a signed feed for each CPU, from the
# statically linked Linux tarballs a release carries.
#
#   package.sh opkg|apk VERSION DIST OUT KEY
#
# DIST holds sbr-linux-<cpu>.tar.gz; OUT receives <format>/<cpu>/, the
# package and the feed's signed index. KEY signs the index: usign's secret
# key for opkg, run where usign is (an OpenWrt 24.10 image), or an EC private
# key in PEM for apk, run where apk-tools 3 can build packages (Alpine).
#
# A package is labelled for every architecture, because the binary is static
# and runs on every OpenWrt CPU flavour of its instruction set (there are
# dozens). Its pre-install script refuses a machine of another one, and each
# CPU has a feed of its own.
set -eu

format=$1
version=$2-r1
dist=$3
mkdir -p "$4"
out=$(cd "$4" && pwd)
key=$5
here=$(cd "$(dirname "$0")" && pwd)

for tarball in "$dist"/sbr-linux-*.tar.gz; do
	cpu=${tarball##*/sbr-linux-}
	cpu=${cpu%.tar.gz}
	case $cpu in
	arm64) machines=aarch64 ;;
	armv7) machines='armv7l | armv8l' ;;
	x86_64) machines=x86_64 ;;
	*)
		echo "no OpenWrt machine names for $cpu" >&2
		exit 1
		;;
	esac
	description="sing-box compatible proxy, static build for $cpu"

	stage=$(mktemp -d)
	mkdir -p "$stage/data/usr/bin" "$stage/data/etc/init.d"
	tar xzf "$tarball" -C "$stage/data/usr/bin" sbr
	cp "$here/sbr.init" "$stage/data/etc/init.d/sbr"
	chmod 755 "$stage/data/usr/bin/sbr" "$stage/data/etc/init.d/sbr"

	# IPKG_INSTROOT is set when installing into an image rather than onto
	# the running router, where uname names the machine building the image;
	# PKG_UPGRADE when opkg replaces the package. An upgrade leaves the
	# service as it was, restarting sbr only if it is running.
	cat > "$stage/preinst" << EOF
#!/bin/sh
[ -n "\${IPKG_INSTROOT:-}" ] && exit 0
case "\$(uname -m)" in
$machines) exit 0 ;;
esac
echo "this sbr package is for $cpu, not \$(uname -m)" >&2
exit 1
EOF
	cat > "$stage/postupgrade" << 'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
pidof sbr > /dev/null && /etc/init.d/sbr restart
exit 0
EOF
	cat > "$stage/postinst" << 'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
if [ "${PKG_UPGRADE:-}" = 1 ]; then
	pidof sbr > /dev/null && /etc/init.d/sbr restart
	exit 0
fi
/etc/init.d/sbr enable
/etc/init.d/sbr restart
exit 0
EOF
	cat > "$stage/prerm" << 'EOF'
#!/bin/sh
[ -n "${IPKG_INSTROOT:-}" ] && exit 0
[ "${PKG_UPGRADE:-}" = 1 ] && exit 0
/etc/init.d/sbr stop
/etc/init.d/sbr disable
exit 0
EOF
	chmod 755 "$stage/preinst" "$stage/postinst" "$stage/postupgrade" "$stage/prerm"

	dir=$out/$format/$cpu
	mkdir -p "$dir"
	case $format in
	opkg)
		file=sbr_${version}_all.ipk
		fields="Package: sbr
Version: $version
Depends: kmod-tun
License: MIT OR Apache-2.0
Section: net
Architecture: all
Installed-Size: $(($(cat "$stage/data/usr/bin/sbr" "$stage/data/etc/init.d/sbr" | wc -c)))"
		mkdir "$stage/control"
		printf '%s\nDescription: %s\n' "$fields" "$description" > "$stage/control/control"
		cp "$stage/preinst" "$stage/postinst" "$stage/prerm" "$stage/control/"
		(cd "$stage/data" && tar czf ../data.tar.gz .)
		(cd "$stage/control" && tar czf ../control.tar.gz .)
		echo 2.0 > "$stage/debian-binary"
		(cd "$stage" && tar czf "$dir/$file" ./debian-binary ./data.tar.gz ./control.tar.gz)
		{
			echo "$fields"
			echo "Filename: $file"
			echo "Size: $(($(wc -c < "$dir/$file")))"
			echo "SHA256sum: $(sha256sum "$dir/$file" | cut -d' ' -f1)"
			echo "Description: $description"
			echo
		} > "$dir/Packages"
		gzip -9c "$dir/Packages" > "$dir/Packages.gz"
		usign -S -m "$dir/Packages" -s "$key" -x "$dir/Packages.sig"
		;;
	apk)
		apk mkpkg --sign-key "$key" \
			--info name:sbr --info "version:$version" --info arch:noarch \
			--info "description:$description" --info "license:MIT OR Apache-2.0" \
			--info url:https://sbr.blit.cc --info depends:kmod-tun \
			--script "pre-install:$stage/preinst" --script "pre-upgrade:$stage/preinst" \
			--script "post-install:$stage/postinst" --script "post-upgrade:$stage/postupgrade" \
			--script "pre-deinstall:$stage/prerm" \
			--files "$stage/data" --output "$dir/sbr-$version.apk"
		# The package was signed a moment ago with a key this machine does
		# not trust.
		apk mkndx --allow-untrusted --sign-key "$key" --output "$dir/packages.adb" "$dir/sbr-$version.apk"
		;;
	*)
		echo "unknown format $format" >&2
		exit 1
		;;
	esac
	rm -rf "$stage"
done
