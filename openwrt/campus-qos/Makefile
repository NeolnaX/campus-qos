# SPDX-License-Identifier: MIT

include $(TOPDIR)/rules.mk

PKG_NAME:=campus-qos
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=NeolnaX
PKG_LICENSE:=MIT

PKG_BUILD_DEPENDS:=rust/host
PKG_BUILD_PARALLEL:=1

# Keep eBPF ELF relocatable maps/symbols intact for Aya loader; strip qos-core via Cargo.
RSTRIP:=:
STRIP:=:

QOS_SRC_DIR:=$(abspath $(CURDIR)/../..)

include $(INCLUDE_DIR)/package.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-package.mk

CARGO_PKG_CONFIG_VARS += CARGO_PROFILE_RELEASE_STRIP=symbols

define Package/campus-qos
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Routing and Redirection
  TITLE:=Zero-overhead Rust + Aya eBPF TCX QoS & Gaming Accelerator
  URL:=https://github.com/NeolnaX/campus-qos
  DEPENDS:=$(RUST_ARCH_DEPENDS) +kmod-sched-core +kmod-sched-bpf
endef

define Package/campus-qos/description
  Zero-overhead Rust + Aya eBPF TCX QoS engine for OpenWrt. Provides lock-free
  EDT virtual-clock shaping on br-lan (pre-NAT), automatic Gaming/Voice/ACK
  fast-lane with dynamic headroom reservation, per-IP rate caps, live tmpfs
  telemetry, and 100% CampusGuard anti-detection coexistence.
endef

define Package/campus-qos/conffiles
/etc/config/campusqos
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(QOS_SRC_DIR)/Cargo.toml $(PKG_BUILD_DIR)/
	[ -f $(QOS_SRC_DIR)/Cargo.lock ] && $(CP) $(QOS_SRC_DIR)/Cargo.lock $(PKG_BUILD_DIR)/ || true
	$(CP) $(QOS_SRC_DIR)/qos-common $(QOS_SRC_DIR)/qos-core $(QOS_SRC_DIR)/xtask $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(call Build/Compile/Cargo,qos-core,)
endef

define Package/campus-qos/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib/campus-qos $(1)/etc/config $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/qos-core $(1)/usr/bin/qos-core
	$(INSTALL_DATA) ./files/qos-ebpf $(1)/usr/lib/campus-qos/qos-ebpf
	$(INSTALL_CONF) ./files/campusqos.config $(1)/etc/config/campusqos
	$(INSTALL_BIN) ./files/campusqos.init $(1)/etc/init.d/campusqos
endef

$(eval $(call BuildPackage,campus-qos))
