"""Tests ko-sandbox-mic's controller and writer against a pactl stand-in:
- the demand they read from the daemon's listings;
- the `start` that the controller writes to the relay's FIFO, and the writer that the controller signals;
- the writer's contract with the relay: `ready` only once the FIFO is open, unbuffered.
Then, where the image's daemon is installed, the tests cover what the daemon touches, the boundary between
recordings, and audio through the writer sample for sample."""

import fcntl
import importlib.machinery
import importlib.util
import itertools
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

PROJECT = Path(__file__).resolve().parents[3]
PROGRAM = PROJECT / "container/ko-agent-sandbox/mic/ko-sandbox-mic"
# The tests load the program as a module without its bytecode cache, which would land in the image's build context.
sys.dont_write_bytecode = True
_loader = importlib.machinery.SourceFileLoader("ko_sandbox_mic", str(PROGRAM))
_spec = importlib.util.spec_from_loader("ko_sandbox_mic", _loader)
mic = importlib.util.module_from_spec(_spec)
_loader.exec_module(mic)

SOURCES = "0\tfifo_input\tmodule-pipe-source.c\ts16le 1ch 16000Hz\tRUNNING\n" \
    "1\tspeaker.monitor\tmodule-null-sink.c\ts16le 1ch 16000Hz\tIDLE\n"
LOOPBACK = "0\t0\t-\tmodule-loopback.c\ts16le 1ch 16000Hz\n"
CLIENT = "7\t0\t12\tprotocol-native.c\ts16le 1ch 16000Hz\n"
MONITOR_CLIENT = "8\t1\t13\tprotocol-native.c\ts16le 1ch 16000Hz\n"


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class ReapingTest(unittest.TestCase):
    def reaped(self, process):
        def end():
            process.kill()
            process.wait()
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream:
                    stream.close()
        self.addCleanup(end)
        return process


class MicTest(ReapingTest):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ko-sandbox-mic-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.directory = self.root / "mic"
        self.directory.mkdir()
        # The stand-in answers each listing from the file `sources` or `outputs`, and appends a client event to
        # `clients`, as the daemon reports a listing's client. `subscribe` waits `subscribe-delay` seconds to register.
        # `subscribe` then prints the new lines of `clients` and the lines of the FIFO `events`, until the FIFO's writer
        # closes the FIFO.
        (self.root / "sources").write_text(SOURCES)
        (self.root / "clients").write_text("")
        self.outputs(LOOPBACK)
        os.mkfifo(self.root / "events")
        pactl = self.bin / "pactl"
        pactl.write_text(
            "#!/bin/sh\n"
            f'case "$*" in\n'
            f'  "list short sources") cat "{self.root}/sources" ;;\n'
            f'  "list short source-outputs") cat "{self.root}/outputs" ;;\n'
            "  subscribe)\n"
            f'    sleep "$(cat "{self.root}/subscribe-delay" 2>/dev/null || echo 0)"\n'
            f'    tail -n 0 -f "{self.root}/clients" & clients=$!\n'
            f'    cat "{self.root}/events"; kill "$clients"; exit 0 ;;\n'
            "  *) exit 1 ;;\n"
            "esac\n"
            f'echo "Event \'new\' on client #$$" >> "{self.root}/clients"\n',
        )
        pactl.chmod(0o755)
        self.saved_path = os.environ["PATH"]
        os.environ["PATH"] = f"{self.bin}:{self.saved_path}"
        self.addCleanup(os.environ.__setitem__, "PATH", self.saved_path)

    def outputs(self, text):
        (self.root / "outputs").write_text(text)

    def request_reader(self):
        """Returns the relay's side of `req`: a FIFO held open for reading, as the relay's exec holds it."""
        os.mkfifo(self.directory / "req")
        fd = os.open(self.directory / "req", os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        return fd

    def requests(self, fd):
        try:
            return os.read(fd, 4096).decode()
        except BlockingIOError:
            return ""

    def controller_process(self):
        """Starts a process standing in for the controller, with its pid file as the controller writes it."""
        process = self.reaped(subprocess.Popen(["sleep", "60"]))
        (self.directory / mic.CONTROLLER_PID_FILE).write_text(f"{process.pid} {mic.start_time(process.pid)}\n")
        return process

    def daemon_fifo(self):
        """Returns the daemon's FIFO, held open read-write as the daemon holds it, by a reader that never blocks."""
        fifo = self.directory / "mic"
        os.mkfifo(fifo)
        reader = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, reader)
        return fifo, reader

    def drain(self, reader):
        try:
            return os.read(reader, 1 << 20)
        except BlockingIOError:
            return b""

    def writer_process(self):
        """Starts a process standing in for a live writer, with its pid file as the writer writes it."""
        process = self.reaped(subprocess.Popen(["sleep", "60"]))
        (self.directory / mic.WRITER_PID_FILE).write_text(f"{process.pid} {mic.start_time(process.pid)}\n")
        return process

    def test_demand_counts_client_streams_on_the_microphone_only(self):
        self.assertEqual(mic.source_index(), "0")
        self.assertEqual(mic.recording_streams("0"), 0)
        self.outputs(LOOPBACK + MONITOR_CLIENT)
        self.assertEqual(mic.recording_streams("0"), 0)
        self.outputs(LOOPBACK + CLIENT + MONITOR_CLIENT)
        self.assertEqual(mic.recording_streams("0"), 1)

    def test_start_on_demand_without_supply_and_not_again_within_the_wait(self):
        fd = self.request_reader()
        clock = Clock()
        controller = mic.Controller(str(self.directory), "0", clock)
        controller.reconcile()
        self.assertEqual(self.requests(fd), "")
        self.outputs(LOOPBACK + CLIENT)
        controller.reconcile()
        self.assertEqual(self.requests(fd), "start\n")
        clock.now += mic.START_WAIT_SECONDS - 0.1
        controller.reconcile()
        self.assertEqual(self.requests(fd), "")
        self.assertAlmostEqual(controller.deadline(), 0.1, places=5)
        # The wait passed with no writer: the exec was slow or failed, so the controller sends another start.
        clock.now += 0.1
        controller.reconcile()
        self.assertEqual(self.requests(fd), "start\n")

    def test_a_writer_that_dies_under_demand_gets_a_new_start(self):
        fd = self.request_reader()
        clock = Clock()
        self.outputs(LOOPBACK + CLIENT)
        writer = self.writer_process()
        controller = mic.Controller(str(self.directory), "0", clock)
        controller.reconcile()
        self.assertEqual(self.requests(fd), "", "a start beside a live writer")
        writer.kill()
        writer.wait()
        controller.reconcile()
        self.assertEqual(self.requests(fd), "start\n")

    def test_events_that_reconcile_nothing_never_postpone_the_timer(self):
        fd = self.request_reader()
        clock = Clock()
        self.outputs(LOOPBACK + CLIENT)
        writer = self.writer_process()
        controller = mic.Controller(str(self.directory), "0", clock)
        controller.reconcile()
        writer.kill()
        writer.wait()
        # The stand-in reports a client event every second, as another program's listings would.
        sent = ""
        for _ in range(int(mic.TICK_SECONDS) + 1):
            clock.now += 1
            controller.woken([b"Event 'new' on client #14"])
            sent += self.requests(fd)
        self.assertEqual(sent, "start\n")

    def test_a_writer_without_demand_is_terminated(self):
        self.request_reader()
        writer = self.writer_process()
        controller = mic.Controller(str(self.directory), "0", Clock())
        controller.reconcile()
        self.assertEqual(writer.wait(timeout=5), -signal.SIGTERM)

    def test_a_pid_file_naming_another_process_is_no_supply(self):
        fd = self.request_reader()
        self.outputs(LOOPBACK + CLIENT)
        other = self.reaped(subprocess.Popen(["sleep", "60"]))
        # The pid is alive, but its start time is not the recorded one: the pid was reused.
        (self.directory / mic.WRITER_PID_FILE).write_text(f"{other.pid} 1\n")
        controller = mic.Controller(str(self.directory), "0", Clock())
        controller.reconcile()
        self.assertEqual(self.requests(fd), "start\n")
        self.outputs(LOOPBACK)
        controller.reconcile()
        self.assertIsNone(other.poll(), "a process the pid file does not name was signalled")

    def test_an_absent_or_unread_request_fifo_is_retried_soon_without_a_wait(self):
        clock = Clock()
        self.outputs(LOOPBACK + CLIENT)
        controller = mic.Controller(str(self.directory), "0", clock)
        controller.reconcile()
        self.assertTrue(controller.undelivered, "ENOENT")
        self.assertAlmostEqual(controller.deadline(), mic.UNDELIVERED_RETRY_SECONDS, places=5)
        os.mkfifo(self.directory / "req")
        controller.reconcile()
        self.assertTrue(controller.undelivered, "ENXIO")
        fd = os.open(self.directory / "req", os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        controller.reconcile()
        self.assertFalse(controller.undelivered)
        self.assertEqual(self.requests(fd), "start\n")

    def test_a_removed_request_fifo_kills_the_relays_reader_waiting_on_it(self):
        # The command line that Podman.fifoRequestReader gives MicRelay's reader.
        os.mkfifo(self.directory / "req")
        reader = self.reaped(subprocess.Popen(["head", "-n", "1", str(self.directory / "req")]))
        # Popen returns once `head` runs, and the FIFO's open is where `head` first sleeps.
        deadline = time.monotonic() + 5
        while Path(f"/proc/{reader.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "S":
            self.assertLess(time.monotonic(), deadline, "head never waited in the FIFO's open")
            time.sleep(0.01)
        os.remove(self.directory / "req")
        self.outputs(LOOPBACK + CLIENT)
        controller = mic.Controller(str(self.directory), "0", Clock())
        controller.reconcile()
        self.assertTrue(controller.undelivered)
        self.assertEqual(reader.wait(timeout=5), -signal.SIGKILL)

    def test_the_reader_is_killed_at_most_every_few_seconds_while_the_request_fifo_stays_missing(self):
        # The stand-in logs each call and runs the real pkill.
        log = self.root / "pkill.log"
        pkill = self.bin / "pkill"
        pkill.write_text(f'#!/bin/sh\necho "$*" >> "{log}"\nexec {shutil.which("pkill")} "$@"\n')
        pkill.chmod(0o755)
        def kills():
            return len(log.read_text().splitlines()) if log.exists() else 0
        self.outputs(LOOPBACK + CLIENT)
        clock = Clock()
        controller = mic.Controller(str(self.directory), "0", clock)
        for _ in range(3):
            controller.reconcile()
        self.assertEqual(kills(), 1)
        # A reader that started after the kill and lost its FIFO too is killed by the next attempt.
        clock.now += mic.READER_KILL_RETRY_SECONDS
        controller.reconcile()
        self.assertEqual(kills(), 2)
        # Finding `req` again, here unread, lets the next removal kill at once.
        os.mkfifo(self.directory / "req")
        controller.reconcile()
        os.remove(self.directory / "req")
        controller.reconcile()
        controller.reconcile()
        self.assertEqual(kills(), 3)

    def test_a_regular_file_in_the_request_fifos_place_takes_no_start_and_kills_the_reader(self):
        os.mkfifo(self.directory / "req")
        reader = self.reaped(subprocess.Popen(["head", "-n", "1", str(self.directory / "req")]))
        deadline = time.monotonic() + 5
        while Path(f"/proc/{reader.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] != "S":
            self.assertLess(time.monotonic(), deadline, "head never waited in the FIFO's open")
            time.sleep(0.01)
        # A writer's shell `>` after the removal leaves a regular file.
        os.remove(self.directory / "req")
        (self.directory / "req").write_text("")
        self.outputs(LOOPBACK + CLIENT)
        controller = mic.Controller(str(self.directory), "0", Clock())
        controller.reconcile()
        self.assertTrue(controller.undelivered)
        self.assertEqual((self.directory / "req").read_text(), "")
        self.assertEqual(reader.wait(timeout=5), -signal.SIGKILL)

    def test_the_controller_reacts_to_stream_events_and_exits_with_the_subscription(self):
        fd = self.request_reader()
        process = self.reaped(subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), "control", str(self.directory)], env=dict(os.environ),
        ))
        events = open(self.root / "events", "w")
        time.sleep(0.5)
        self.outputs(LOOPBACK + CLIENT)
        # A client event is not a stream event, and gives the controller no reason to list.
        events.write("Event 'new' on client #14\n")
        events.flush()
        time.sleep(0.5)
        self.assertEqual(self.requests(fd), "")
        events.write("Event 'new' on source-output #7\n")
        events.flush()
        deadline = time.monotonic() + 3
        received = ""
        while not received and time.monotonic() < deadline:
            time.sleep(0.05)
            received = self.requests(fd)
        self.assertEqual(received, "start\n")
        events.close()
        self.assertEqual(process.wait(timeout=5), 0)

    def test_a_stream_opened_before_the_subscription_registers_gets_a_start(self):
        fd = self.request_reader()
        (self.root / "subscribe-delay").write_text("1")
        # The open is read-write, so it does not wait for the subscription's reader.
        events = os.open(self.root / "events", os.O_RDWR)
        self.addCleanup(os.close, events)
        # The loop runs a controller, then the controller that the entrypoint starts again after it.
        for run in ("first", "restarted"):
            self.outputs(LOOPBACK)
            controller = self.reaped(subprocess.Popen(
                [sys.executable, "-I", str(PROGRAM), "control", str(self.directory)], env=dict(os.environ),
            ))
            # The stream opens after a listing at the start would have run, and before the subscription registers.
            # The stand-in reports no event for the stream, so only a listing finds it before the timer.
            time.sleep(0.5)
            self.outputs(LOOPBACK + CLIENT)
            deadline = time.monotonic() + 3
            received = ""
            while not received and time.monotonic() < deadline:
                time.sleep(0.05)
                received = self.requests(fd)
            self.assertEqual(received, "start\n", run)
            controller.kill()
            controller.wait()

    def test_a_stream_closing_while_the_writer_forwards_ends_the_writer_through_the_controller(self):
        self.request_reader()
        self.outputs(LOOPBACK + CLIENT)
        events = os.open(self.root / "events", os.O_RDWR)
        self.addCleanup(os.close, events)
        self.reaped(subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), "control", str(self.directory)], env=dict(os.environ),
        ))
        deadline = time.monotonic() + 3
        while not (self.directory / mic.CONTROLLER_PID_FILE).exists():
            self.assertLess(time.monotonic(), deadline, "the controller wrote no pid file")
            time.sleep(0.05)
        fifo, _ = self.daemon_fifo()
        writer = self.write(fifo)
        self.assertEqual(writer.stdout.readline(), b"ready\n")
        # The writer's pid file came before its `ready`: from its demand check on, the writer counts as supply.
        self.outputs(LOOPBACK)
        os.write(events, b"Event 'remove' on source-output #7\n")
        self.assertEqual(writer.wait(timeout=2), 0, "the controller left the writer forwarding")
        self.assertFalse((self.directory / mic.WRITER_PID_FILE).exists())

    def write(self, fifo, stdin=subprocess.PIPE):
        return self.reaped(subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), "write", str(fifo)],
            stdin=stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ),
        ))

    def test_a_writer_without_demand_exits_without_a_word(self):
        fifo = self.directory / "mic"
        os.mkfifo(fifo)
        writer = self.write(fifo)
        out, _ = writer.communicate(timeout=5)
        self.assertEqual((writer.returncode, out), (0, b""))
        self.assertFalse((self.directory / mic.WRITER_PID_FILE).exists())

    def test_the_writer_says_ready_once_the_fifo_is_open_and_copies_until_terminated(self):
        self.outputs(LOOPBACK + CLIENT)
        self.controller_process()
        fifo, reader = self.daemon_fifo()
        writer = self.write(fifo)
        # `ready` arrives while the writer waits on stdin, so the writer wrote it unbuffered.
        self.assertEqual(writer.stdout.readline(), b"ready\n")
        pid, _ = (self.directory / mic.WRITER_PID_FILE).read_text().split()
        self.assertEqual(int(pid), writer.pid)
        writer.stdin.write(b"\x01\x02" * 320)
        writer.stdin.flush()
        deadline = time.monotonic() + 3
        received = b""
        while len(received) < 640 and time.monotonic() < deadline:
            time.sleep(0.05)
            try:
                received += os.read(reader, 4096)
            except BlockingIOError:
                pass
        self.assertEqual(received, b"\x01\x02" * 320, "the writer held audio")
        # SIGTERM interrupts the blocked read, and the writer removes its pid file.
        writer.send_signal(signal.SIGTERM)
        self.assertEqual(writer.wait(timeout=5), 0)
        self.assertFalse((self.directory / mic.WRITER_PID_FILE).exists())

    def test_the_writer_never_says_ready_without_a_fifo_it_can_open(self):
        self.outputs(LOOPBACK + CLIENT)
        self.controller_process()
        target = self.directory / "mic"
        target.write_text("")
        writer = self.write(target)
        out, _ = writer.communicate(timeout=5)
        self.assertEqual((writer.returncode, out), (1, b""))
        target.unlink()
        # A FIFO that nobody reads means that the daemon is gone.
        os.mkfifo(target)
        writer = self.write(target)
        out, _ = writer.communicate(timeout=5)
        self.assertNotEqual(writer.returncode, 0)
        self.assertEqual(out, b"")
        self.assertTrue(stat.S_ISFIFO(os.lstat(target).st_mode))
        self.assertFalse((self.directory / mic.WRITER_PID_FILE).exists())

    def test_the_writer_never_says_ready_without_its_controller(self):
        self.outputs(LOOPBACK + CLIENT)
        fifo, _ = self.daemon_fifo()
        writer = self.write(fifo)
        out, _ = writer.communicate(timeout=5)
        self.assertEqual((writer.returncode, out), (1, b""), "no controller pid file")
        # A live process whose start time is not the recorded one stands for the controller's pid, reused.
        other = self.reaped(subprocess.Popen(["sleep", "60"]))
        (self.directory / mic.CONTROLLER_PID_FILE).write_text(f"{other.pid} 1\n")
        writer = self.write(fifo)
        out, _ = writer.communicate(timeout=5)
        self.assertEqual((writer.returncode, out), (1, b""), "a reused controller pid")

    def test_frames_are_whole_and_atomic(self):
        self.assertEqual(mic.frame_prefix(b""), 0)
        self.assertEqual(mic.frame_prefix(b"a"), 0)
        self.assertEqual(mic.frame_prefix(b"abc"), 2)
        self.assertEqual(mic.frame_prefix(bytes(100001)), select.PIPE_BUF)
        self.assertEqual(select.PIPE_BUF % 2, 0)

    def test_fragments_of_odd_lengths_reach_the_fifo_as_whole_frames_in_order(self):
        self.outputs(LOOPBACK + CLIENT)
        self.controller_process()
        fifo, reader = self.daemon_fifo()
        writer = self.write(fifo)
        self.assertEqual(writer.stdout.readline(), b"ready\n")
        sent = bytes(range(256)) * 64
        received = b""
        offset = 0
        for length in (1, 333, 7, 4097, 1, 9000, 65, 2880):
            writer.stdin.write(sent[offset:offset + length])
            writer.stdin.flush()
            offset += length
            time.sleep(0.1)
            got = self.drain(reader)
            # Everything the FIFO holds after a pause is whole frames: no write split a frame.
            self.assertEqual(len(got) % 2, 0, f"after {offset} bytes")
            received += got
        self.assertEqual(offset, len(sent))
        self.assertEqual(received, sent)

    def test_the_controllers_death_ends_the_writer_while_audio_flows(self):
        self.outputs(LOOPBACK + CLIENT)
        controller = self.controller_process()
        fifo, reader = self.daemon_fifo()
        writer = self.write(fifo)
        self.assertEqual(writer.stdout.readline(), b"ready\n")
        writer.stdin.write(bytes(640))
        writer.stdin.flush()
        controller.kill()
        controller.wait()
        self.assertEqual(writer.wait(timeout=5), 0)
        self.assertFalse((self.directory / mic.WRITER_PID_FILE).exists())

    def test_the_controllers_death_ends_a_writer_held_by_a_full_fifo(self):
        self.outputs(LOOPBACK + CLIENT)
        controller = self.controller_process()
        # The daemon stopped reading, so nothing drains the FIFO.
        fifo, _ = self.daemon_fifo()
        writer = self.write(fifo)
        self.assertEqual(writer.stdout.readline(), b"ready\n")
        feeding = threading.Thread(target=self.feed, args=(writer, 1 << 20), daemon=True)
        feeding.start()
        time.sleep(0.5)
        self.assertIsNone(writer.poll(), "the writer ended before the controller did")
        controller.kill()
        controller.wait()
        self.assertEqual(writer.wait(timeout=5), 0)

    def feed(self, writer, size):
        try:
            writer.stdin.write(bytes(size))
            writer.stdin.flush()
        except (BrokenPipeError, ValueError, OSError):
            pass


ENTRYPOINT = PROJECT / "container/ko-agent-sandbox/ko-sandbox-entrypoint"
CONFIG = PROJECT / "container/ko-agent-sandbox/mic/mic.pa"
# The daemon passes these values through unchanged, so a capture counts each sequence's samples: EARLIER, which no
# stream may receive, and LATER, which the stream must receive.
EARLIER, LATER = 1111, 2222


def pcm(values):
    return b"".join(struct.pack("<h", value) for value in values)


def pcm_values(raw):
    return [value for (value,) in struct.iter_unpack("<h", raw[: len(raw) - len(raw) % 2])]


@unittest.skipUnless(shutil.which("pulseaudio") and shutil.which("parecord"), "needs the image's PulseAudio")
class DaemonTest(ReapingTest):
    """The daemon as the entrypoint starts it, from the repository's script. The daemon runs under a temporary
    directory in place of the session's, with its own socket and FIFO, beside any session daemon."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="ko-sandbox-mic-daemon-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "home"
        self.home.mkdir()
        # The script names the FIFO as ../mic under PULSE_RUNTIME_PATH, as in the image.
        self.fifo = self.root / "mic"
        self.env = {
            "PATH": os.environ["PATH"],
            "HOME": str(self.home),
            "PULSE_CONFIG_PATH": str(self.root / "pulse-config"),
            "PULSE_STATE_PATH": str(self.root / "pulse-state"),
            "PULSE_RUNTIME_PATH": str(self.root / "pulse-runtime"),
            "PULSE_COOKIE": str(self.root / "pulse-config/cookie"),
            "PULSE_SERVER": f"unix:{self.root}/pulse-runtime/native",
        }
        for name in ("pulse-config", "pulse-state", "pulse-runtime"):
            (self.root / name).mkdir(mode=0o700)
        # The entrypoint's command line, with its script swapped for the repository's.
        line = re.search(r"^\s*(pulseaudio -n .*?)>>", ENTRYPOINT.read_text().replace("\\\n", " "), re.M)
        command = [
            f"--file={CONFIG}" if word.startswith("--file=") else word for word in shlex.split(line.group(1))
        ]
        self.daemon = self.reaped(subprocess.Popen(
            command, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        deadline = time.monotonic() + 10
        while not (self.fifo.exists() and self.pactl("info").returncode == 0):
            self.assertIsNone(self.daemon.poll(), "the daemon exited")
            self.assertLess(time.monotonic(), deadline, "the daemon did not answer")
            time.sleep(0.1)
        self.fifo_writer = os.open(self.fifo, os.O_WRONLY)
        self.addCleanup(os.close, self.fifo_writer)
        self.fifo_burst = os.open(self.fifo, os.O_WRONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, self.fifo_burst)

    def pactl(self, *arguments):
        return subprocess.run(["pactl", *arguments], env=self.env, capture_output=True)

    def stream(self):
        """Starts a client recording the microphone, as agy's `parec` does. The client records into a file, which
        nothing has to read while it records. A pipe read only at the stop fills up, and the stream then stops
        taking samples (doc/limitations.md, "Pipes as small as 8 KiB")."""
        with tempfile.NamedTemporaryFile(dir=self.root, suffix=".pcm", delete=False) as recording:
            stream = self.reaped(subprocess.Popen(
                ["parecord", "--raw", "--format=s16le", "--rate=16000", "--channels=1", "--latency-msec=20",
                 "--device=fifo_input"],
                env=self.env, stdout=recording, stderr=subprocess.DEVNULL,
            ))
        stream.recording = Path(recording.name)
        return stream

    def stopped(self, stream):
        stream.send_signal(signal.SIGINT)
        stream.wait(timeout=10)
        return pcm_values(stream.recording.read_bytes())

    def burst(self, value, samples):
        """Writes up to `samples` samples of `value` at once, as many as the FIFO takes without blocking. A paused
        daemon reads none, and pipe(7) lets a FIFO hold as little as one page."""
        try:
            written = os.write(self.fifo_burst, pcm([value] * samples))
        except BlockingIOError:
            written = 0
        self.assertGreater(written, 0, "the FIFO took no sample")

    def paced(self, value, seconds):
        for _ in range(int(seconds * 50)):
            os.write(self.fifo_writer, pcm([value] * 320))
            time.sleep(0.02)

    def test_the_daemon_keeps_to_its_directories_serves_its_socket_and_loads_no_module(self):
        info = self.pactl("info")
        self.assertIn(b"Default Source: fifo_input", info.stdout)
        refused = self.pactl("load-module", "module-null-sink", "sink_name=other")
        self.assertNotEqual(refused.returncode, 0)
        self.assertEqual(list(self.home.iterdir()), [], "the daemon wrote under HOME")
        cookies = [path for path in self.root.rglob("*cookie*") if path.parent != self.root / "pulse-config"]
        self.assertEqual(cookies, [])

    def test_the_controller_sends_start_for_a_stream_on_the_daemon(self):
        os.mkfifo(self.root / "req")
        requests = os.open(self.root / "req", os.O_RDONLY | os.O_NONBLOCK)
        self.addCleanup(os.close, requests)
        self.reaped(subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), "control", str(self.root)],
            env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ))
        self.stream()
        deadline = time.monotonic() + 3
        received = b""
        while not received and time.monotonic() < deadline:
            time.sleep(0.05)
            try:
                received = os.read(requests, 64)
            except BlockingIOError:
                pass
        self.assertEqual(received, b"start\n")

    def idle_then_stream(self, delayed):
        """Writes EARLIER while no stream is open, then opens a stream and writes LATER."""
        if delayed:
            self.daemon.send_signal(signal.SIGSTOP)
        self.burst(EARLIER, 8000)
        stream = self.stream()
        time.sleep(0.3)
        if delayed:
            self.daemon.send_signal(signal.SIGCONT)
        self.paced(LATER, 1)
        time.sleep(0.3)
        return self.stopped(stream)

    def stream_then_stream(self, delayed):
        """Closes the first stream and opens the second in quick succession, with the tail of EARLIER written across
        the switch, then writes LATER."""
        first = self.stream()
        time.sleep(0.3)
        self.paced(EARLIER, 0.5)
        if delayed:
            self.daemon.send_signal(signal.SIGSTOP)
        self.burst(EARLIER, 3200)
        first.send_signal(signal.SIGINT)
        second = self.stream()
        if delayed:
            time.sleep(0.3)
            self.daemon.send_signal(signal.SIGCONT)
        first.communicate(timeout=10)
        time.sleep(0.2)
        self.paced(LATER, 1)
        time.sleep(0.3)
        return self.stopped(second)

    def assert_boundary(self, case, delayed):
        try:
            values = case(delayed)
        finally:
            self.daemon.send_signal(signal.SIGCONT)
        # A count above zero would be the design's limit to record, not a timing to tune (doc/mic.md,
        # "The daemon").
        self.assertEqual(values.count(EARLIER), 0, f"{case.__name__}, daemon delayed: {delayed}")
        self.assertGreater(values.count(LATER), 15000, f"{case.__name__}, daemon delayed: {delayed}")

    def test_no_sample_written_before_a_stream_reaches_it(self):
        for case in (self.idle_then_stream, self.stream_then_stream):
            for delayed in (False, True):
                self.assert_boundary(case, delayed)

    def test_no_sample_written_before_a_stream_reaches_it_through_a_one_page_fifo(self):
        fcntl.fcntl(self.fifo_writer, fcntl.F_SETPIPE_SZ, os.sysconf("SC_PAGE_SIZE"))
        for case in (self.idle_then_stream, self.stream_then_stream):
            for delayed in (False, True):
                self.assert_boundary(case, delayed)

    def test_no_sample_written_before_a_stream_reaches_it_under_cpu_load(self):
        load = [
            subprocess.Popen([sys.executable, "-I", "-c", "while True: pass"]) for _ in range(os.cpu_count() * 2)
        ]
        try:
            for case in (self.idle_then_stream, self.stream_then_stream):
                for delayed in (False, True):
                    self.assert_boundary(case, delayed)
        finally:
            for process in load:
                process.kill()
                process.wait()

    def test_audio_through_the_writer_arrives_sample_for_sample_in_odd_fragments(self):
        stream = self.stream()
        controller = self.reaped(subprocess.Popen(["sleep", "60"]))
        (self.root / mic.CONTROLLER_PID_FILE).write_text(f"{controller.pid} {mic.start_time(controller.pid)}\n")
        time.sleep(0.3)
        writer = self.reaped(subprocess.Popen(
            [sys.executable, "-I", str(PROGRAM), "write", str(self.fifo)],
            env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ))
        self.assertEqual(writer.stdout.readline(), b"ready\n")
        # A ramp with no zero, so the daemon's silence between writes cannot be mistaken for the ramp.
        sent = list(range(1, 16001))
        raw = pcm(sent)
        sizes = itertools.cycle((1, 639, 3, 1281, 7, 4095))
        offset = 0
        while offset < len(raw):
            size = next(sizes)
            writer.stdin.write(raw[offset:offset + size])
            writer.stdin.flush()
            offset += size
            time.sleep(0.01)
        writer.stdin.close()
        self.assertEqual(writer.wait(timeout=10), 0)
        time.sleep(0.5)
        received = [value for value in self.stopped(stream) if value != 0]
        self.assertEqual(received, sent)


CLAUDE = Path("/usr/bin/claude")
# The test's own claude.ai sign-in, in the persistent volume. The session's sign-in would serve as well, but a refresh
# that the test's CLI makes, after a 401 for one, rotates the refresh token that the session holds.
RECORDER_CONFIG = Path(os.environ.get("CLAUDE_CONFIG_DIR", Path.home() / ".claude")) / "ko-sandbox-mic-test"
# The arguments with which `/voice` records through SoX: raw signed 16-bit mono at 16 kHz from the default device, in
# 1024-byte buffers (doc/mic.md, "Claude Code").
REC_RECORDING = ["-q", "--buffer", "1024", "-t", "raw", "-r", "16000", "-e", "signed", "-b", "16", "-c", "1", "-"]


def screen_text(screen):
    """A pseudo-terminal's bytes without the escape sequences, its words separated by single spaces."""
    text = re.sub(r"\x1b\[[0-9;?<>=]*[A-Za-z~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>]", "",
                  screen.decode("utf-8", "replace"))
    return " ".join(text.split())


class Terminal:
    """A command in a pseudo-terminal, read until a condition holds. Each read names the stage it waits for, and fails
    with that stage and the screen's end when the command ends or the stage times out."""

    def __init__(self, command, cwd, env):
        self.leader, follower = os.openpty()
        self.process = subprocess.Popen(
            command, cwd=cwd, env=env, stdin=follower, stdout=follower, stderr=follower, start_new_session=True,
        )
        os.close(follower)
        self.screen = bytearray()

    def read(self, stage, seconds):
        """Reads what the command printed within `seconds`."""
        if select.select([self.leader], [], [], seconds)[0]:
            try:
                chunk = os.read(self.leader, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                raise AssertionError(f"{stage}: the CLI ended first; the screen ends: {self.tail()}")
            self.screen.extend(chunk)

    def wait(self, stage, done, seconds, key=None):
        """Reads until `done()` holds; with `key`, types it meanwhile at a held key's repeat rate."""
        deadline = time.monotonic() + seconds
        while not done():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"{stage}: not seen after {seconds}s; the screen ends: {self.tail()}")
            if key is None:
                self.read(stage, min(remaining, 0.2))
            else:
                self.type(key)
                time.sleep(0.03)
                self.read(stage, 0)

    def pause(self, stage, seconds):
        """Reads for `seconds` while the CLI settles."""
        deadline = time.monotonic() + seconds
        while (remaining := deadline - time.monotonic()) > 0:
            self.read(stage, min(remaining, 0.2))

    def type(self, text):
        """Types `text`, and gives the screen's length before it, from which `shows` searches."""
        since = len(self.screen)
        os.write(self.leader, text.encode())
        return since

    def shows(self, text, since=0):
        """Whether the screen printed `text` from byte `since` on. The CLI's redraws drop spaces between words, so the
        match ignores spaces."""
        return text.replace(" ", "") in screen_text(bytes(self.screen[since:])).replace(" ", "")

    def tail(self):
        return screen_text(bytes(self.screen))[-600:]

    def close(self):
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        self.process.wait()
        os.close(self.leader)


def recorder_execs(trace, stand_ins):
    """The argument lists of the stand-ins that a strace log shows executed, in order."""
    names = {f"{stand_ins}/{name}" for name in ("arecord", "sox", "rec")}
    execs = []
    for line in trace.read_text().splitlines() if trace.exists() else []:
        match = re.search(r'execve\("([^"]+)", \[(.*?)\]', line)
        if match and match.group(1) in names:
            execs.append([json.loads(word) for word in re.findall(r'"(?:[^"\\]|\\.)*"', match.group(2))])
    return execs


def is_recording(argv):
    return argv[0] == "rec" and argv[1:] != ["--version"]


# The variables that would make the test's CLI a child of the session's, or select a provider or credential other
# than the test's own claude.ai sign-in. Every other variable, the proxy and the user's network opt-outs among them,
# reaches the CLI.
SESSION_VARIABLES = {"CLAUDECODE", "CLAUDE_PID", "AI_AGENT", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_EXECPATH"}
SESSION_PREFIXES = ("CLAUDE_CODE_SESSION", "CLAUDE_CODE_CHILD", "CLAUDE_CODE_MESSAGING")
PROVIDER_VARIABLES = {"CLAUDE_CODE_OAUTH_TOKEN"}
PROVIDER_PREFIXES = ("ANTHROPIC_", "CLAUDE_CODE_USE_")


def recorder_environment(environ, stand_ins, rec_log):
    """The environment of the test's CLI: `environ` without the session's and the provider's variables, with the
    stand-ins first on PATH and the test's own configuration."""
    env = {
        name: value for name, value in environ.items()
        if name not in SESSION_VARIABLES | PROVIDER_VARIABLES
        and not name.startswith(SESSION_PREFIXES + PROVIDER_PREFIXES)
    }
    env.update(
        PATH=f"{stand_ins}:{environ['PATH']}",
        CLAUDE_CONFIG_DIR=str(RECORDER_CONFIG),
        DISABLE_AUTOUPDATER="1",
        TERM="xterm-256color",
        KO_SANDBOX_MIC_REC_LOG=str(rec_log),
    )
    return env


class RecorderEnvironmentTest(unittest.TestCase):
    def test_the_cli_keeps_the_users_network_settings_and_loses_the_sessions_and_other_credentials(self):
        kept = {
            "HTTPS_PROXY": "http://egress-proxy:3128",
            "NODE_EXTRA_CA_CERTS": "/etc/ssl/certs/ca-certificates.crt",
            "CLAUDE_CODE_DISABLE_FEATURE_FLAGS": "1",
            "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
            "CLAUDE_CODE_CLIENT_CERT": "/certs/client.pem",
            "CLAUDE_CODE_CLIENT_KEY": "/certs/client.key",
            "CLAUDE_CODE_PLUGIN_DIRS": "/etc/claude-code/plugins",
        }
        dropped = {
            "CLAUDECODE": "1",
            "CLAUDE_PID": "2",
            "AI_AGENT": "claude-code",
            "CLAUDE_CODE_ENTRYPOINT": "cli",
            "CLAUDE_CODE_EXECPATH": "/usr/bin/claude",
            "CLAUDE_CODE_SESSION_ID": "session",
            "CLAUDE_CODE_SESSION_ATTENDED": "1",
            "CLAUDE_CODE_CHILD_SESSION": "1",
            "CLAUDE_CODE_CHILD_NOTES_DIR": "/tmp/notes",
            "CLAUDE_CODE_MESSAGING_SOCKET": "/tmp/socket",
            "CLAUDE_CODE_MESSAGING_TOKEN": "token",
            "CLAUDE_CODE_OAUTH_TOKEN": "token",
            "CLAUDE_CODE_USE_BEDROCK": "1",
            "ANTHROPIC_API_KEY": "key",
            "ANTHROPIC_AUTH_TOKEN": "token",
            "ANTHROPIC_BASE_URL": "https://example.invalid",
        }
        env = recorder_environment({"PATH": "/usr/bin", "CLAUDE_CONFIG_DIR": "/session", **kept, **dropped},
                                   Path("/stand-ins"), Path("/log"))
        self.assertEqual({name: env.get(name) for name in kept}, kept)
        self.assertEqual(set(dropped) & set(env), set())
        self.assertEqual(env["PATH"], "/stand-ins:/usr/bin")
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], str(RECORDER_CONFIG))


class ClaudeCodeRecorderContractTest(unittest.TestCase):
    """What the daemon serves of Claude Code's `/voice` on Linux, measured from the image's CLI (doc/mic.md, "Claude
    Code"): the test turns voice mode on with `/voice` in a pseudo-terminal, then holds space to dictate, and records
    the recorders that the CLI runs. A release that changes the order of the recorders, SoX's arguments, or what
    dictation's `rec` writes to fails here.
    - The CLI 2.1.346 holds none of the recorders' names or arguments as text. The microphone check that the CLI runs
      on turning voice mode on ends its `rec` within milliseconds, before a stand-in could write, so strace records
      every exec's arguments. Dictation's `rec` lives, and the stand-in records what its stdout is.
    - Stand-ins on PATH answer `--version`: `arecord` fails, so the CLI turns to SoX as where `arecord` is absent,
      and `sox` and `rec` succeed without a daemon.
    - `/voice` needs a claude.ai sign-in, which the test keeps in a configuration directory of its own. A lock on that
      directory keeps a second run from toggling voice mode or rewriting its state meanwhile.
    - `SandboxMicTest` runs this class on its own, and reads a skip's reason from KO_SANDBOX_MIC_SKIP_FILE: a passing
      Python run does not tell sbt what it skipped."""

    @classmethod
    def skip(cls, reason):
        if skip_file := os.environ.get("KO_SANDBOX_MIC_SKIP_FILE"):
            Path(skip_file).write_text(reason)
        raise unittest.SkipTest(reason)

    @classmethod
    def setUpClass(cls):
        if os.environ.get("KO_SANDBOX_MIC_SUITE") == "without-claude":
            raise unittest.SkipTest("SandboxMicTest runs it on its own")
        if not (CLAUDE.exists() and Path("/etc/ko-agent-sandbox/mic.pa").exists()):
            cls.skip("needs the image")
        if not shutil.which("strace"):
            cls.skip("needs strace: run `ko-sandbox-apt-get update && ko-sandbox-apt-get install strace`")
        sign_in = (
            "needs a claude.ai sign-in of its own: "
            f"run `CLAUDE_CONFIG_DIR={shlex.quote(str(RECORDER_CONFIG))} claude`, then /login"
        )
        if not RECORDER_CONFIG.is_dir():
            cls.skip(sign_in)
        lock = os.open(RECORDER_CONFIG, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX)
            status = cls.sign_in_status()
            if status != ("claude.ai", "firstParty"):
                reported = "no sign-in" if status is None else "authMethod {}, apiProvider {}".format(*status)
                cls.skip(f"{sign_in} (`claude auth status` reports {reported})")
            with tempfile.TemporaryDirectory(prefix="ko-sandbox-mic-claude-") as root:
                cls.check_execs, cls.dictation_execs, cls.dictations = cls.recorders_run(Path(root))
        finally:
            os.close(lock)

    @staticmethod
    def sign_in_status():
        """The authentication method and API provider of the test's configuration, as the CLI reports them in the
        environment the test runs it with, or None when it reports no sign-in."""
        result = subprocess.run(
            [str(CLAUDE), "auth", "status"], capture_output=True, text=True, timeout=60,
            env=recorder_environment(os.environ, Path("/nonexistent"), Path("/nonexistent")),
        )
        try:
            status = json.loads(result.stdout)
        except ValueError:
            return None
        return (status.get("authMethod"), status.get("apiProvider")) if status.get("loggedIn") is True else None

    @staticmethod
    def prepared_config():
        """The test's configuration with voice mode off, onboarding done, and its workspace trusted. `/voice` toggles
        voice mode in the settings, so each run starts from none."""
        workspace = RECORDER_CONFIG / "workspace"
        workspace.mkdir(exist_ok=True)
        # The CLI keys trust by the real path, and ~/.claude links into the persistent volume.
        workspace = workspace.resolve()
        (RECORDER_CONFIG / "settings.json").write_text("{}\n")
        state_file = RECORDER_CONFIG / ".claude.json"
        state = json.loads(state_file.read_text()) if state_file.exists() else {}
        state["hasCompletedOnboarding"] = True
        state.setdefault("projects", {}).setdefault(str(workspace), {})["hasTrustDialogAccepted"] = True
        # The rename replaces the file whole, so a run killed mid-write leaves the previous state for the next one.
        staging = state_file.with_name(state_file.name + ".staging")
        staging.write_text(json.dumps(state))
        os.replace(staging, state_file)
        return workspace

    @classmethod
    def recorders_run(cls, root):
        """The argument lists of the recorders that the CLI runs from `/voice` up to voice mode being on, and from
        then through a dictation, and the lines that dictation's `rec` logs: the file type of its stdout, then its
        arguments."""
        stand_ins = root / "bin"
        stand_ins.mkdir()
        dictation_log = root / "dictation"
        scripts = {
            "arecord": "exit 1",
            "sox": '[ "$1" = --version ] && { echo "sox:      SoX v14.4.2"; exit 0; }\nexit 1',
            # Silence until the CLI stops it, as a microphone that hears nothing.
            "rec": '[ "$1" = --version ] && { echo "rec:      SoX v14.4.2"; exit 0; }\n'
                   'printf "%s %s\\n" "$(stat -L -c %F /proc/$$/fd/1 | tr " " _)" "$*" >> "$KO_SANDBOX_MIC_REC_LOG"\n'
                   "trap 'exit 0' TERM\nwhile :; do head -c 3200 /dev/zero; sleep 0.1; done",
        }
        for name, body in scripts.items():
            (stand_ins / name).write_text(f"#!/bin/sh\n{body}\n")
            (stand_ins / name).chmod(0o755)
        workspace = cls.prepared_config()
        trace = root / "trace"
        env = recorder_environment(os.environ, stand_ins, dictation_log)

        def logged():
            return dictation_log.read_text().splitlines() if dictation_log.exists() else []

        def recordings():
            return sum(map(is_recording, recorder_execs(trace, stand_ins)))

        terminal = Terminal(
            ["strace", "-f", "-qq", "-s", "200", "-e", "trace=execve", "-o", str(trace), str(CLAUDE)], workspace, env,
        )
        try:
            terminal.wait("the prompt", lambda: "❯".encode() in terminal.screen, 60)
            terminal.pause("the prompt", 2)
            typed = terminal.type("/voice")
            terminal.wait("the /voice command in the menu", lambda: terminal.shows("Toggle voice mode", typed), 10)
            entered = terminal.type("\r")
            terminal.wait("the microphone check's rec", lambda: recordings() > 0, 30)
            terminal.wait("voice mode on", lambda: terminal.shows("Hold space to record", entered), 30)
            # What ran before the hold is the microphone check's; dictation has to add a recording and a log line.
            before_hold = len(recorder_execs(trace, stand_ins))
            logged_before_hold = len(logged())
            terminal.wait(
                "dictation's rec",
                lambda: len(logged()) > logged_before_hold
                and sum(map(is_recording, recorder_execs(trace, stand_ins)[before_hold:])) > 0,
                15,
                key=" ",
            )
        finally:
            terminal.close()
        execs = recorder_execs(trace, stand_ins)
        return execs[:before_hold], execs[before_hold:], logged()[logged_before_hold:]

    def first(self, execs, argv):
        self.assertIn(argv, execs, f"the CLI ran {execs}")
        return execs.index(argv)

    def test_the_cli_records_through_sox_rec_when_arecord_fails(self):
        for phase in (self.check_execs, self.dictation_execs):
            self.assertLess(self.first(phase, ["arecord", "--version"]), self.first(phase, ["sox", "--version"]))
            self.assertLess(self.first(phase, ["sox", "--version"]), self.first(phase, ["rec", "--version"]))
            self.assertLess(self.first(phase, ["rec", "--version"]), self.first(phase, ["rec", *REC_RECORDING]))

    def test_rec_records_the_default_device_as_the_daemon_serves_it(self):
        for phase in (self.check_execs, self.dictation_execs):
            recordings = [argv for argv in phase if is_recording(argv)]
            self.assertTrue(recordings, f"the CLI ran {phase}")
            self.assertEqual(recordings, [["rec", *REC_RECORDING]] * len(recordings))

    def test_dictations_rec_writes_to_a_socket_or_fifo(self):
        # The CLI's runtime connects a child's piped stdio through a socket pair.
        self.assertTrue(self.dictations, "dictation's rec logged nothing")
        for line in self.dictations:
            kind, arguments = line.split(" ", 1)
            self.assertIn(kind, ("socket", "fifo"), line)
            self.assertEqual(arguments.split(), REC_RECORDING)


if __name__ == "__main__":
    unittest.main()
