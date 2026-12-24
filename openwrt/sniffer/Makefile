# OpenWrt package. It builds the sources two directories up, so the repository can be used as a feed:
#
#     echo "src-link sniffer /path/to/repository/openwrt" >> feeds.conf

include $(TOPDIR)/rules.mk

PKG_NAME:=sniffer
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_MAINTAINER:=Vitalii Shkibtan
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_PARALLEL:=1

SOURCE_ROOT:=$(CURDIR)/../..

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/sniffer
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Passive packet sniffer and home network monitor
  URL:=https://github.com/vetalguru/sniffer
  DEPENDS:=+libstdcpp
endef

define Package/sniffer/description
  Shows packets like tcpdump does, or a table of which device talks to whom and how much.
  It only reads traffic. For root it gives up its privileges before it looks at the first packet.
endef

CMAKE_OPTIONS += -DSNIFFER_BUILD_TESTS=OFF

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) $(SOURCE_ROOT)/CMakeLists.txt $(SOURCE_ROOT)/LICENSE $(SOURCE_ROOT)/include $(SOURCE_ROOT)/src \
		$(PKG_BUILD_DIR)/
endef

define Package/sniffer/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/sniffer $(1)/usr/bin/
endef

$(eval $(call BuildPackage,sniffer))
