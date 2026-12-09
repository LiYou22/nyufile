CC = gcc
CFLAGS = -g -O2 -pedantic -std=gnu17 -Wall -Werror -Wextra
DEPFLAGS = -MMD -MP
LDLIBS = -lcrypto
TARGET = nyufile

SRCS = nyufile.c
OBJS = $(SRCS:.c=.o)
DEPS = $(SRCS:.c=.d)

all : $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

%.o : %.c
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

.PHONY: clean all
clean:
	rm -f $(TARGET) $(OBJS) $(DEPS)

-include $(DEPS)
