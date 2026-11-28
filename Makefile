CXX ?= g++
CXXFLAGS ?= -O2 -std=c++20 -fPIC -Wall -Wextra
MOC := $(shell pkg-config --variable=libexecdir Qt6Core)/moc
QT_WIDGET_CFLAGS := $(shell pkg-config --cflags Qt6Widgets Qt6Gui Qt6Core wayland-client)
QT_WIDGET_LIBS := $(shell pkg-config --libs Qt6Widgets Qt6Gui Qt6Core wayland-client) -lLayerShellQtInterface
QT_DBUS_CFLAGS := $(shell pkg-config --cflags Qt6DBus Qt6Core)
QT_DBUS_LIBS := $(shell pkg-config --libs Qt6DBus Qt6Core)

.PHONY: all clean test

all: build/asudo-prompt build/asudo-fprint

build/asudo-prompt: prompt/asudo_prompt.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(QT_WIDGET_CFLAGS) $< -o $@ $(QT_WIDGET_LIBS)

build/asudo_fprint.moc: prompt/asudo_fprint.cpp
	@mkdir -p build
	$(MOC) $< -o $@

build/asudo-fprint: prompt/asudo_fprint.cpp build/asudo_fprint.moc
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(QT_DBUS_CFLAGS) -Ibuild $< -o $@ $(QT_DBUS_LIBS)

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

clean:
	rm -rf build
