/* WHY: socket creation plus one raw connect proves ptrace without inheriting observer fds. */
#define _GNU_SOURCE
#include <sys/socket.h>
#include <sys/syscall.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
int main(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1) return 90;
    struct sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_port = htons(9);
    if (inet_pton(AF_INET, "192.0.2.1", &address.sin_addr) != 1) return 91;
    long result = syscall(SYS_connect, fd, &address, sizeof(address));
    int blocked = result == -1 && errno == ENETUNREACH;
    close(fd);
    return blocked ? 0 : 92;
}
