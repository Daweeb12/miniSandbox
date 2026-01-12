CC = gcc
CFLAGS = -Wall -Iinclude -g
LDFLAGS = -lseccomp

SRC = src/main.c src/sandbox.c src/profile.c src/handler.c src/network.c src/get_file_path.c
OUT = bin/sandbox

all: $(OUT)

$(OUT): $(SRC)
	@mkdir -p bin
	$(CC) $(CFLAGS) $(SRC) -o $(OUT) $(LDFLAGS)

test: all
	gcc tests/untrusted.c -o bin/untrusted
	$(OUT) bin/untrusted

clean:
	rm -rf bin
