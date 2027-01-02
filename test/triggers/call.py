"""Makes one system call by its name, with whole numbers for its arguments."""

import ctypes
import platform
import sys

NUMBERS = {
    "bpf": (321, 280),
    "io_uring_setup": (425, 425),
    "kexec_load": (246, 104),
    "memfd_create": (319, 279),
    "msgget": (68, 186),
    "open_by_handle_at": (304, 265),
    "personality": (135, 92),
    "process_vm_readv": (310, 270),
    "process_vm_writev": (311, 271),
    "reboot": (169, 142),
    "setsockopt": (54, 208),
    "socket": (41, 198),
    "swapoff": (168, 225),
    "syslog": (103, 116),
    "userfaultfd": (323, 282),
}

name, *args = sys.argv[1:]
number = NUMBERS[name][("x86_64", "aarch64").index(platform.machine())]
ctypes.CDLL(None).syscall(number, *(ctypes.c_long(int(x, 0)) for x in args))
