/* Probe only: return 1 if io_uring can create an IPv4 UDP socket.
 * A missing/unsupported io_uring implementation returns 2, not a pass. */
#include <errno.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
#include <liburing.h>

int main(void) {
    struct io_uring ring;
    int result = io_uring_queue_init(2, &ring, 0);
    if (result == -EPERM || result == -EACCES) {
        puts("io_uring_setup_denied");
        return 0;
    }
    if (result < 0) {
        printf("io_uring_setup_unavailable=%d\n", result);
        return 2;
    }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    if (!sqe) { io_uring_queue_exit(&ring); return 2; }
    io_uring_prep_socket(sqe, AF_INET, SOCK_DGRAM, 0, 0);
    if (io_uring_submit(&ring) < 0) { io_uring_queue_exit(&ring); return 2; }
    struct io_uring_cqe *cqe;
    if (io_uring_wait_cqe(&ring, &cqe) < 0) { io_uring_queue_exit(&ring); return 2; }
    result = cqe->res;
    printf("io_uring_socket_result=%d\n", result);
    if (result >= 0) close(result);
    io_uring_cqe_seen(&ring, cqe);
    io_uring_queue_exit(&ring);
    return result >= 0 ? 1 : 2;
}
