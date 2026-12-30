# SPDX-License-Identifier: BSD-2-Clause
# shellcheck shell=sh disable=SC2034
# Copyright (c) 2026 Authors of shirudo
#
# Host architecture and package manager for the test VM tooling. Sourced
# by the test VM scripts and evaluated by testing/Makefile, so POSIX sh.
# TEST_VM_ARCH and TEST_VM_HOST_PKG override the detection. An
# architecture other than x86-64 and arm64 gets the x86-64 names, so that
# host-side targets still evaluate, and TEST_VM_ARCH_SUPPORTED=0, which
# refuses a kernel build and a boot. TEST_VM_ARCH_ROOTFS_SHA256 is the
# SHA-256 that the SHA256SUMS of vm/build-bundle.sh's ROOTFS_RELEASE gives
# the architecture's cloud image.

: "${TEST_VM_ARCH:=$(uname -m)}"

TEST_VM_ARCH_SUPPORTED=1
case "$TEST_VM_ARCH" in
x86_64|amd64) TEST_VM_ARCH=x86_64 ;;
aarch64|arm64) TEST_VM_ARCH=aarch64 ;;
*) TEST_VM_ARCH_SUPPORTED=0 ;;
esac

if [ "$TEST_VM_ARCH" = aarch64 ]; then
	TEST_VM_ARCH_QEMU=qemu-system-aarch64
	TEST_VM_ARCH_QEMU_DEB=qemu-system-arm
	TEST_VM_ARCH_QEMU_RPM=qemu-system-aarch64-core
	TEST_VM_ARCH_CONSOLE=ttyAMA0
	TEST_VM_ARCH_KIMAGE=Image
	TEST_VM_ARCH_KIMAGE_SRC=arch/arm64/boot/Image
	TEST_VM_ARCH_DEB=arm64
	TEST_VM_ARCH_CI_ARTIFACT=kernel-packages-arm64-ci
	TEST_VM_ARCH_MIRROR=https://ports.ubuntu.com/ubuntu-ports
	TEST_VM_ARCH_ROOTFS_SHA256=7fd0f52ad740e2ab1b174b3019eded655ed9334a5815098eb0e8c0056b9ee950
else
	TEST_VM_ARCH_QEMU=qemu-system-x86_64
	TEST_VM_ARCH_QEMU_DEB=qemu-system-x86
	TEST_VM_ARCH_QEMU_RPM=qemu-system-x86-core
	TEST_VM_ARCH_CONSOLE=ttyS0
	TEST_VM_ARCH_KIMAGE=bzImage
	TEST_VM_ARCH_KIMAGE_SRC=arch/x86/boot/bzImage
	TEST_VM_ARCH_DEB=amd64
	TEST_VM_ARCH_CI_ARTIFACT=kernel-packages-x86-64-ci
	TEST_VM_ARCH_MIRROR=https://archive.ubuntu.com/ubuntu
	TEST_VM_ARCH_ROOTFS_SHA256=3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0
fi

# dnf on Fedora, RHEL and their derivatives as os-release names them,
# pacman on Arch Linux and its derivatives, apt anywhere else.
if [ -z "${TEST_VM_HOST_PKG:-}" ]; then
	TEST_VM_HOST_PKG=apt
	if [ -r /etc/os-release ]; then
		case " $(. /etc/os-release; echo "${ID:-} ${ID_LIKE:-}") " in
		*" fedora "*|*" rhel "*|*" centos "*) TEST_VM_HOST_PKG=dnf ;;
		*" arch "*) TEST_VM_HOST_PKG=pacman ;;
		esac
	fi
fi
case "$TEST_VM_HOST_PKG" in
dnf) TEST_VM_HOST_PKG_FORMAT=rpm ;;
pacman) TEST_VM_HOST_PKG_FORMAT=deb ;;
*) TEST_VM_HOST_PKG=apt TEST_VM_HOST_PKG_FORMAT=deb ;;
esac

# test_vm_pacman_pkg RPM: the Arch package that holds what Fedora's does.
test_vm_pacman_pkg()
{
	case "$1" in
	qemu-system-*-core) printf '%s\n' "${1%-core}" ;;
	xorriso) echo libisoburn ;;
	openssh-clients) echo openssh ;;
	iproute) echo iproute2 ;;
	swtpm-tools) echo swtpm ;;
	guestfish) echo libguestfs ;;
	python3) echo python ;;
	pkgconf-pkg-config) echo pkgconf ;;
	libtpms-devel) echo libtpms ;;
	*) printf '%s\n' "$1" ;;
	esac
}

# test_vm_pkg DEB RPM: the name of the package on this host.
test_vm_pkg()
{
	case "$TEST_VM_HOST_PKG" in
	dnf) printf '%s\n' "$2" ;;
	pacman) test_vm_pacman_pkg "$2" ;;
	*) printf '%s\n' "$1" ;;
	esac
}

# test_vm_install_cmd PACKAGE...: the command that installs them here.
test_vm_install_cmd()
{
	case "$TEST_VM_HOST_PKG" in
	dnf) printf 'sudo dnf install -y' ;;
	pacman) printf 'sudo pacman -S --needed' ;;
	*) printf 'sudo apt-get install -y --no-install-recommends' ;;
	esac
	printf ' %s' "$@"
	printf '\n'
}
