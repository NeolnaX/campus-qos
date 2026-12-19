# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

LUCI_TITLE:=LuCI Support for CampusQoS (Rust + Aya eBPF)
LUCI_DEPENDS:=+campus-qos +luci-base
LUCI_PKGARCH:=all

PKG_VERSION:=0.2.0
PKG_RELEASE:=1

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
