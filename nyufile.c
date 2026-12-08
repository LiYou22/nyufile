#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdbool.h>
#include "fat32.h"

#define PARSE_SUCCESS 0
#define PARSE_FAILURE 1

struct file_args {
  const char *disk;
  char mode;
  const char *filename;
  const char *sha1;
};

static void print_usage(void) {
  fputs("Usage: ./nyufile disk <options>\n"
        " -i                     Print the file system information.\n"
        " -l                     List the root directory.\n"
        " -r filename [-s sha1]  Recover a contiguous file.\n"
        " -R filename -s sha1    Recover a possibly non-contiguous file.\n",
        stdout);
}

int parse_fargs(int argc, char *argv[], struct file_args *fargs) {
  // If the number of command line arguments is less than 3, it must be invalid
  if (argc < 3)
    return PARSE_FAILURE;

  // Capture command line optional arguments
  optind = 2; // Starting from argv[2]
  opterr = 0; // Disable unnecessary erro messages
  int ch;
  while ((ch = getopt(argc, argv, "ilr:R:s:")) != -1) {
    switch (ch) {
    case 'i':
      if (fargs->mode != 0)
        return PARSE_FAILURE;
      fargs->mode = 'i';
      break;
    case 'l':
      if (fargs->mode != 0)
        return PARSE_FAILURE;
      fargs->mode = 'l';
      break;
    case 'r':
      if (optarg[0] == '-' || fargs->mode != 0)
        return PARSE_FAILURE;
      fargs->mode = 'r';
      fargs->filename = optarg;
      break;
    case 'R':
      if (fargs->mode != 0)
        return PARSE_FAILURE;
      fargs->mode = 'R';
      fargs->filename = optarg;
      break;
    case 's':
      if ((fargs->mode != 'r' && fargs->mode != 'R') || fargs->sha1 != NULL)
        return PARSE_FAILURE;
      fargs->sha1 = optarg;
      break;
    default:
      return PARSE_FAILURE;
    }
  }

  /* Edge cases:
   * 1. extra arguments left
   * 2. no flags appears (e.g. ./nyufile disk --)
   * 3. -R doesn't followed by -s
   */
  if (optind < argc || fargs->mode == 0 ||
      (fargs->mode == 'R' && fargs->sha1 == NULL)) {
    return PARSE_FAILURE;
  }

  // Fill up the disk field of fargs
  fargs->disk = argv[1];

  return PARSE_SUCCESS;
}

static void print_fsysinfo(const BootEntry *be) {
    printf("Number of FATs = %u\n", be->BPB_NumFATs);
    printf("Number of bytes per sector = %hu\n", be->BPB_BytsPerSec);
    printf("Number of sectors per cluster = %hhu\n", be->BPB_SecPerClus);
    printf("Number of reserved sectors = %hu\n", be-> BPB_RsvdSecCnt);
}

int main(int argc, char *argv[]) {
  struct file_args fargs = {0};

  /* Validate usage */
  if (parse_fargs(argc, argv, &fargs) == PARSE_FAILURE) {
    print_usage();
    return EXIT_FAILURE;
  }

  // Open the disk file
  bool writable = (fargs.mode == 'r' || fargs.mode == 'R');
  int oflag = writable ? O_RDWR : O_RDONLY;
  int fd = open(fargs.disk, oflag);
  if (fd == -1) {
    perror("open() fails");
    return EXIT_FAILURE;
  }

  // Map the file content to memory
  struct stat st;
  if (fstat(fd, &st) == -1) {
    perror("fstat() fails");
    return EXIT_FAILURE;
  }

  int prot  = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
  void *buffer = mmap(NULL, st.st_size, prot, MAP_SHARED, fd, 0);
  if (buffer == MAP_FAILED) {
    perror("mmap() fails");
    return EXIT_FAILURE;
  }

  close(fd);

  switch (fargs.mode) {
  case 'i':
    print_fsysinfo((const BootEntry*) buffer);
    break;
  case 'l':
    break;
  case 'r':
    break;
  case 'R':
    break;
  default:
    break;
  }

  // Unmap the disk
  munmap(buffer, st.st_size);

  return 0;
}