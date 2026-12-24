# A test app that calls the proof app as a hostile app would. See check.sh.

ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

APPNAME         = "Caller"
APPVERSION      = "0.1.0"
APP_SOURCE_PATH += src

ICON_STAX = ../app/icons/app_32px.gif
ICON_FLEX = ../app/icons/app_40px.gif

# The keys the app may derive: the ones the Zcash app may, or with ALLOWED=other none of those.
CURVE_APP_LOAD_PARAMS = jubjub
ifeq ($(ALLOWED),other)
PATH_APP_LOAD_PARAMS = "44'/1'"
else
PATH_APP_LOAD_PARAMS = "32'/133'"
endif
VARIANT_PARAM  = COIN
VARIANT_VALUES = caller

include $(BOLOS_SDK)/Makefile.standard_app
