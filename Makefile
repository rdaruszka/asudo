CXX ?= g++
BUILD ?= build
CXXFLAGS ?= -O2 -std=c++20 -fPIC -Wall -Wextra
# -fPIE comes first so the -fPIC Qt requires still wins at compile time; -pie makes the link a PIE.
HARDEN_CXXFLAGS := -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now
MOC := $(shell pkg-config --variable=libexecdir Qt6Core)/moc
QT_WIDGET_CFLAGS := $(shell pkg-config --cflags Qt6Widgets Qt6Gui Qt6Core wayland-client)
QT_WIDGET_LIBS := $(shell pkg-config --libs Qt6Widgets Qt6Gui Qt6Core wayland-client) -lLayerShellQtInterface
QT_DBUS_CFLAGS := $(shell pkg-config --cflags Qt6DBus Qt6Core)
QT_DBUS_LIBS := $(shell pkg-config --libs Qt6DBus Qt6Core)

.PHONY: all clean test

all: $(BUILD)/asudo-prompt $(BUILD)/asudo-fprint

$(BUILD)/asudo-prompt: prompt/asudo_prompt.cpp Makefile
	@mkdir -p $(BUILD)
	$(CXX) $(HARDEN_CXXFLAGS) $(CXXFLAGS) $(QT_WIDGET_CFLAGS) $< -o $@ $(QT_WIDGET_LIBS) $(HARDEN_LDFLAGS)

$(BUILD)/asudo_fprint.moc: prompt/asudo_fprint.cpp
	@mkdir -p $(BUILD)
	$(MOC) $< -o $@

$(BUILD)/asudo-fprint: prompt/asudo_fprint.cpp $(BUILD)/asudo_fprint.moc Makefile
	@mkdir -p $(BUILD)
	$(CXX) $(HARDEN_CXXFLAGS) $(CXXFLAGS) $(QT_DBUS_CFLAGS) -I$(BUILD) $< -o $@ $(QT_DBUS_LIBS) $(HARDEN_LDFLAGS)

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

clean:
	rm -rf $(BUILD)
