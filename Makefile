CXX ?= g++
CXXFLAGS ?= -O2 -std=c++20 -fPIC -Wall -Wextra
QT_CFLAGS := $(shell pkg-config --cflags Qt6Widgets Qt6Gui Qt6Core)
QT_LIBS := $(shell pkg-config --libs Qt6Widgets Qt6Gui Qt6Core) -lLayerShellQtInterface

.PHONY: all clean test

all: build/asudo-prompt

build/asudo-prompt: prompt/asudo_prompt.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $(QT_CFLAGS) $< -o $@ $(QT_LIBS)

test:
	PYTHONPATH=src python3 -m unittest discover -s tests -v

clean:
	rm -rf build
