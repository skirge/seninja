from ..expr import Bool
from .os_file import OsFileHandler


class Windows(OsFileHandler):
    def __init__(self):
        super().__init__()
        self.stdin_fd = self.open("__stdin", "r--")
        self.stdout_fd = self.open("__stdout", "-w-")
        self.stderr_fd = self.open("__stderr", "-w-")

    def get_syscall_by_number(self, n):
        raise NotImplementedError

    def get_stdin_stream(self):
        session = self.descriptors_map[self.stdin_fd]
        session_idx = session.seek_idx
        session.seek(0)
        res = session.read(session.symfile.file_size)
        session.seek(session_idx)

        return res

    def get_stdout_stream(self):
        session = self.descriptors_map[self.stdout_fd]
        session_idx = session.seek_idx
        session.seek(0)
        res = session.read(session.symfile.file_size)
        session.seek(session_idx)

        return res

    def copy(self):
        res = Windows()
        super().copy_to(res)
        res.stdin_fd = self.stdin_fd
        res.stdout_fd = self.stdout_fd
        res.stderr_fd = self.stderr_fd
        return res

    def merge(self, other, merge_condition: Bool):
        assert isinstance(other, Windows)
        pass  # TODO implement this
