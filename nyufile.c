#include "fat32.h"
#include <fcntl.h>
#include <openssl/sha.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define PARSE_SUCCESS 0
#define PARSE_FAILURE 1
#define SHA_DIGEST_LENGTH 20
#define EMPTY_FILE_SHA1 "da39a3ee5e6b4b0d3255bfef95601890afd80709"

/********************  Milestone 1: validate usage ********************/

struct file_args {
  const char *disk;
  char mode;
  const char *filename;
  const char *sha1;
};

static void print_usage(void) {
  fputs("Usage: ./nyufile disk <options>\n"
        "  -i                     Print the file system information.\n"
        "  -l                     List the root directory.\n"
        "  -r filename [-s sha1]  Recover a contiguous file.\n"
        "  -R filename -s sha1    Recover a possibly non-contiguous file.\n",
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

/********************  Milestone 2: print the file system information
 * ********************/

static void print_fsysinfo(const BootEntry *be) {
  printf("Number of FATs = %u\n", be->BPB_NumFATs);
  printf("Number of bytes per sector = %hu\n", be->BPB_BytsPerSec);
  printf("Number of sectors per cluster = %hhu\n", be->BPB_SecPerClus);
  printf("Number of reserved sectors = %hu\n", be->BPB_RsvdSecCnt);
}

/********************  Milestone 3: list the root directory
 * ********************/

static uint8_t *get_cluster_addr(const BootEntry *be, unsigned int clus_n) {
  //  Compute the sector number of the first sector of n-th cluster
  size_t sec = (be->BPB_RsvdSecCnt + be->BPB_NumFATs * be->BPB_FATSz32 +
                (clus_n - 2) * be->BPB_SecPerClus);
  // Return the address of that sector from the start of the disk
  return (uint8_t *)be + sec * be->BPB_BytsPerSec;
}

static uint32_t *get_fat_addr(const BootEntry *be, unsigned int fat_n) {
  // Compute the sector number of the first sector of n-th FAT table
  size_t sec = (be->BPB_RsvdSecCnt + fat_n * be->BPB_FATSz32);
  // Return the address of that sector from the start of the disk
  return (uint32_t *)((const uint8_t *)be + sec * be->BPB_BytsPerSec);
}

static void format_filename(char *dest, const unsigned char *src, bool is_dir) {
  int idx = 0;
  for (int j = 0; j < 8 && src[j] != ' '; ++j) {
    dest[idx++] = src[j];
  }

  // Append the extension
  if (src[8] != ' ') {
    dest[idx++] = '.';
    for (int j = 8; j < 11 && src[j] != ' '; ++j) {
      dest[idx++] = src[j];
    }
  }

  // If the entry is a directory, append a / indicator.
  if (is_dir)
    dest[idx++] = '/';

  // Add the null terminator
  dest[idx++] = '\0';
}

static void print_rootdir_entries_info(const BootEntry *be) {
  // Locate the FAT
  const uint32_t *fat = get_fat_addr(be, 0);

  // Some variables used during iteration
  size_t n = be->BPB_SecPerClus * be->BPB_BytsPerSec /
             sizeof(DirEntry); // Number of Directory Entries per cluster
  size_t entry_cnt = 0;        // Number of valid diectory entries
  bool done = false;           // Indicator of reaching empty entry

  // Iterate over the clusters of the root directory based on the FAT
  // FAT32 uses only 28 of its 32 bits -> mask out the high 4 bits when going to
  // the next cluster
  for (unsigned int clus_n = be->BPB_RootClus; !done && clus_n < 0x0ffffff8;
       clus_n = fat[clus_n] & 0x0FFFFFFF) {

    // Get cluster base address
    const uint8_t *clus_addr = get_cluster_addr(be, clus_n);

    // Iterave over directory entries in the cluster
    for (size_t i = 0; i < n; ++i) {
      const DirEntry *de = (const DirEntry *)clus_addr + i;

      // Skip deleted entries and LFN entries
      if (de->DIR_Name[0] == 0xE5 || de->DIR_Attr == 0x0F)
        continue;
      // Stops at empty enties
      if (de->DIR_Name[0] == 0x00) {
        done = true;
        break;
      }

      // Construct the file name
      bool is_dir = (de->DIR_Attr & 0x10);
      char filename[14];
      format_filename(filename, de->DIR_Name, is_dir);

      uint32_t s_clus = ((uint32_t)de->DIR_FstClusHI << 16) | de->DIR_FstClusLO;

      if (is_dir) {
        printf("%s (starting cluster = %u)\n", filename, s_clus);
      } else if (de->DIR_FileSize == 0) {
        printf("%s (size = %u)\n", filename, de->DIR_FileSize);
      } else {
        printf("%s (size = %u, starting cluster = %u)\n", filename,
               de->DIR_FileSize, s_clus);
      }

      ++entry_cnt;
    }
  }

  printf("Total number of entries = %zu\n", entry_cnt);
}

/********************  Milestone 4 & 5 & 6 & 7 & 8: file recovery
 * ********************/

static bool is_sha1_match(const BootEntry *be, const DirEntry *de,
                          const char *ref) {
  if (de->DIR_FileSize == 0)
    return strcmp(EMPTY_FILE_SHA1, ref) == 0;

  char sha1[2 * SHA_DIGEST_LENGTH + 1];

  unsigned int s_clus = ((uint32_t)de->DIR_FstClusHI << 16) | de->DIR_FstClusLO;
  unsigned char md[SHA_DIGEST_LENGTH];
  SHA1(get_cluster_addr(be, s_clus), de->DIR_FileSize, md);

  for (int i = 0; i < SHA_DIGEST_LENGTH; ++i) {
    sprintf(sha1 + i * 2, "%02x", md[i]);
  }

  return strcmp(sha1, ref) == 0;
}

static void recover_file_helper(BootEntry *be, DirEntry *de,
                                const char *target_file) {
  // Change the first byte back
  de->DIR_Name[0] = target_file[0];

  // Setup the FAT
  if (de->DIR_FileSize == 0)
    return;

  unsigned int s_clus = ((uint32_t)de->DIR_FstClusHI << 16) | de->DIR_FstClusLO;
  size_t bytes_per_clus = (be->BPB_SecPerClus * be->BPB_BytsPerSec);
  unsigned int e_clus =
      s_clus + (de->DIR_FileSize + bytes_per_clus - 1) / bytes_per_clus - 1;

  for (int i = 0; i < be->BPB_NumFATs; ++i) {
    uint32_t *fat = get_fat_addr(be, i);
    for (unsigned int j = s_clus; j < e_clus; ++j)
      fat[j] = j + 1;
    fat[e_clus] = 0x0ffffff8;
  }
}

static void recover_file(BootEntry *be, const char *target_file,
                         const char *sha1_ref) {
  // Locate the FAT
  const uint32_t *fat = get_fat_addr(be, 0);

  // Some variables used during iteration
  size_t n = be->BPB_SecPerClus * be->BPB_BytsPerSec /
             sizeof(DirEntry); // Number of Directory Entries per cluster
  bool done = false;           // Indicator of reaching empty entry
  DirEntry *match =
      NULL;             // Deleted entry that matches the target -> to be found
  size_t match_cnt = 0; // Number of matched entries

  // Iterate over the clusters of the root directory based on the FAT
  // Search for deleted files that match the filenames
  for (unsigned int clus_n = be->BPB_RootClus; !done && clus_n < 0x0ffffff8;
       clus_n = fat[clus_n] & 0x0FFFFFFF) {

    // Get cluster base address
    const uint8_t *clus_addr = get_cluster_addr(be, clus_n);

    // Iterave over directory entries in the cluster
    for (size_t i = 0; i < n; ++i) {
      DirEntry *de = (DirEntry *)clus_addr + i;

      // Stops at empty enties
      if (de->DIR_Name[0] == 0x00) {
        done = true;
        break;
      }

      // Skip over undeleted files, LFN entries, and directories
      if (de->DIR_Name[0] != 0xE5 || de->DIR_Attr == 0x0F ||
          de->DIR_Attr & 0x10)
        continue;

      // Construct the file name
      char filename[14];
      format_filename(filename, de->DIR_Name, false);

      // Check if filename matches the target -> skip over the first byte
      if (strcmp(filename + 1, target_file + 1) != 0)
        continue;

      // Filter out the file that doesn't match the given sha1
      if (sha1_ref != NULL && !is_sha1_match(be, de, sha1_ref))
        continue;

      match = de;
      ++match_cnt;
    }
  }

  if (match_cnt == 0) {
    printf("%s: file not found\n", target_file);
  } else if (match_cnt > 1 && sha1_ref == NULL) {
    printf("%s: multiple candidates found\n", target_file);
  } else {
    // Recover the matched entry
    recover_file_helper(be, match, target_file);
    if (sha1_ref != NULL) {
      printf("%s: successfully recovered with SHA-1\n", target_file);
    } else {
      printf("%s: successfully recovered\n", target_file);
    }
  }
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

  int prot = writable ? (PROT_READ | PROT_WRITE) : PROT_READ;
  void *buffer = mmap(NULL, st.st_size, prot, MAP_SHARED, fd, 0);
  if (buffer == MAP_FAILED) {
    perror("mmap() fails");
    return EXIT_FAILURE;
  }

  close(fd);

  switch (fargs.mode) {
  case 'i':
    print_fsysinfo((const BootEntry *)buffer);
    break;
  case 'l':
    print_rootdir_entries_info((const BootEntry *)buffer);
    break;
  case 'r':
    recover_file((BootEntry *)buffer, fargs.filename, fargs.sha1);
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