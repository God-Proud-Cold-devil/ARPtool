CC = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2
LDFLAGS = -lpthread -lws2_32 -liphlpapi

SRC_DIR = src
INC_DIR = include
BUILD_DIR = build
EXE_NAME = arptool

SOURCES = $(wildcard $(SRC_DIR)/*.cpp)
OBJECTS = $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(SOURCES))

all: $(BUILD_DIR)/$(EXE_NAME)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(CC) $(CXXFLAGS) -I$(INC_DIR) -c $< -o $@

$(BUILD_DIR)/$(EXE_NAME): $(OBJECTS)
	$(CC) $(CXXFLAGS) $^ -o $@ $(LDFLAGS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)

run: $(BUILD_DIR)/$(EXE_NAME)
	./$(BUILD_DIR)/$(EXE_NAME)

.PHONY: all clean run