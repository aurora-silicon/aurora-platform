/* aurora-qa-lock-part <block device>: make it read-only for this boot (BLKROSET) and read that back. */
#include <fcntl.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <linux/fs.h>

int main(int argc, char **argv)
{
	int fd, ro = 1;

	if (argc != 2 || (fd = open(argv[1], O_RDONLY | O_CLOEXEC)) < 0) {
		perror("aurora-qa-lock-part: open");
		return 1;
	}
	if (ioctl(fd, BLKROSET, &ro)) {
		perror("aurora-qa-lock-part: BLKROSET");
		return 1;
	}
	ro = 0;
	if (ioctl(fd, BLKROGET, &ro) || !ro) {
		fprintf(stderr, "aurora-qa-lock-part: %s is still writable\n", argv[1]);
		return 1;
	}
	return 0;
}
