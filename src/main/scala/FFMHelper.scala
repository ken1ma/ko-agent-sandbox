package agentsandbox.launcher

import java.io.IOException
import java.nio.file.Path
import java.lang.foreign.{
  Arena, FunctionDescriptor, Linker, MemoryLayout, MemorySegment, StructLayout, SymbolLookup, ValueLayout,
}
import scala.util.Using
import scala.util.control.NonFatal

object FFMHelper:

  /** Windows. */
  object kernel32:

    // ENABLE_PROCESSED_OUTPUT | ENABLE_VIRTUAL_TERMINAL_PROCESSING. SetConsoleMode's documentation asks
    // for the first flag wherever the second is used, and an inherited mode can lack the first.
    private val EscapeProcessing = 0x0001 | 0x0004

    /** Whether the console behind `fd` (1 or 2) renders escape sequences. The method asks the console to render
      * them if it does not yet.
      * - A console interprets escape sequences only under ENABLE_VIRTUAL_TERMINAL_PROCESSING, and
      *   prints them as text otherwise.
      * - GetConsoleMode fails on a redirected stream, so this method is also Windows' `isatty`.
      * - The mode is left set at exit, as the shells and Windows Terminal set it themselves.
      *
      * Every failure answers false, as `libc.isatty` below does. kernel32 is one of the KnownDLLs, which
      * Windows loads from System32 whatever the search path holds.
      */
    def enableVirtualTerminalProcessing(fd: Int): Boolean =
      try
        val linker = Linker.nativeLinker()
        val lookup = SymbolLookup.libraryLookup("kernel32", Arena.global())
        def function(name: String, descriptor: FunctionDescriptor) =
          linker.downcallHandle(lookup.find(name).orElseThrow(), descriptor)
        val getStdHandle =
          function("GetStdHandle", FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.JAVA_INT))
        val getConsoleMode = function(
          "GetConsoleMode",
          FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
        )
        val setConsoleMode = function(
          "SetConsoleMode",
          FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
        )
        Using.resource(Arena.ofConfined()): arena =>
          // STD_OUTPUT_HANDLE is -11 and STD_ERROR_HANDLE -12.
          val console: MemorySegment = getStdHandle.invokeExact(-10 - fd)
          val mode = arena.allocate(ValueLayout.JAVA_INT)
          val isConsole: Int = getConsoleMode.invokeExact(console, mode)
          val current = mode.get(ValueLayout.JAVA_INT, 0L)
          if isConsole == 0 then false
          else if (current & EscapeProcessing) == EscapeProcessing then true
          else
            val accepted: Int = setConsoleMode.invokeExact(console, current | EscapeProcessing)
            accepted != 0
      catch case NonFatal(_) => false

    /** `SetEnvironmentVariableW(name, NULL)`: removes the variable from what a process this one creates
      * inherits. Throws on failure, because a value a child should not inherit must not stay there
      * quietly. */
    def clearEnvironmentVariable(name: String): Unit =
      val linker = Linker.nativeLinker()
      val lookup = SymbolLookup.libraryLookup("kernel32", Arena.global())
      val handle = linker.downcallHandle(
        lookup.find("SetEnvironmentVariableW").orElseThrow(),
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
      )
      Using.resource(Arena.ofConfined()): arena =>
        val cleared: Int = handle.invokeExact(wide(arena, name), MemorySegment.NULL)
        if cleared == 0 then throw IOException(s"SetEnvironmentVariableW could not remove $name")

    // CreateFileW arguments:
    // - no access right, which opens a file only for its attributes;
    // - every share mode;
    // - OPEN_EXISTING;
    // - FILE_FLAG_BACKUP_SEMANTICS, which a directory handle needs, and FILE_FLAG_OPEN_REPARSE_POINT,
    //   which opens a link itself rather than its target.
    private val ShareAll = 0x1 | 0x2 | 0x4
    private val OpenExisting = 3
    private val BackupSemantics = 0x02000000
    private val OpenReparsePoint = 0x00200000
    // BY_HANDLE_FILE_INFORMATION: nNumberOfLinks is the eleventh DWORD, after the attributes, three
    // FILETIMEs, the volume serial and the two size halves.
    private val ByHandleFileInformationSize = 52L
    private val NumberOfLinksOffset = 40L

    /**
     * How many names the file has (`nNumberOfLinks`), or None where the file cannot be opened or asked.
     * Windows' `basic` and `dos` attribute views have no link count, so `unix:nlink` has no counterpart
     * in java.nio there. Every failure answers None, and the caller refuses what it cannot count.
     */
    def numberOfLinks(file: Path): Option[Int] =
      try
        val linker = Linker.nativeLinker()
        val lookup = SymbolLookup.libraryLookup("kernel32", Arena.global())
        def function(name: String, descriptor: FunctionDescriptor) =
          linker.downcallHandle(lookup.find(name).orElseThrow(), descriptor)
        val createFile = function(
          "CreateFileW",
          FunctionDescriptor.of(
            ValueLayout.ADDRESS,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS,
            ValueLayout.JAVA_INT,
            ValueLayout.JAVA_INT,
            ValueLayout.ADDRESS,
          ),
        )
        val getFileInformation = function(
          "GetFileInformationByHandle",
          FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
        )
        val closeHandle =
          function("CloseHandle", FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS))
        Using.resource(Arena.ofConfined()): arena =>
          val handle: MemorySegment = createFile.invokeExact(
            wide(arena, file.toAbsolutePath.toString),
            0,
            ShareAll,
            MemorySegment.NULL,
            OpenExisting,
            BackupSemantics | OpenReparsePoint,
            MemorySegment.NULL,
          )
          // INVALID_HANDLE_VALUE is all bits set.
          if handle.address() == -1L then None
          else
            try
              val information = arena.allocate(ByHandleFileInformationSize, ValueLayout.JAVA_INT.byteAlignment())
              val answered: Int = getFileInformation.invokeExact(handle, information)
              Option.when(answered != 0)(information.get(ValueLayout.JAVA_INT, NumberOfLinksOffset))
            finally
              val _: Int = closeHandle.invokeExact(handle)
      catch case NonFatal(_) => None

    /** `text` as the NUL-terminated UTF-16 string the `W` entry points read. */
    private def wide(arena: Arena, text: String): MemorySegment =
      val terminated = (text + "\u0000").getBytes(java.nio.charset.StandardCharsets.UTF_16LE)
      arena.allocateFrom(ValueLayout.JAVA_BYTE, terminated*)

  /** macOS and Linux. */
  object libc:

    /** `isatty`. The launcher asks it about the stream that a line goes to: stderr for the launcher's
      * own lines, stdout for the `--stats` report. A reader redirects that stream to keep the lines, and
      * `System.console()` does not say which stream is redirected: it is null when stdin or stdout is no
      * terminal (measured on JDK 25). The method is restricted, as execvp below is.
      *
      * Every failure answers "not a terminal". The first caller is `fail`, and a platform without the
      * symbol, or one that denies the call, must lose the color rather than the refusal text.
      */
    def isatty(fd: Int): Boolean =
      try
        val linker = Linker.nativeLinker()
        val handle = linker.downcallHandle(
          linker.defaultLookup().find("isatty").orElseThrow(),
          FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.JAVA_INT),
        )
        // The ascription is necessary for the same reason as in execvp below.
        val answer: Int = handle.invokeExact(fd)
        answer != 0
      catch case NonFatal(_) => false

    /** `unsetenv`: removes the variable from what a process this one starts inherits. Throws on
      * failure, as kernel32.clearEnvironmentVariable does. */
    def unsetenv(name: String): Unit =
      val linker = Linker.nativeLinker()
      val handle = linker.downcallHandle(
        linker.defaultLookup().find("unsetenv").orElseThrow(),
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS),
      )
      Using.resource(Arena.ofConfined()): arena =>
        val removed: Int = handle.invokeExact(arena.allocateFrom(name))
        if removed != 0 then throw IOException(s"unsetenv could not remove $name")

    /** `setenv`, replacing the variable in what execvp hands over. Throws on failure, as unsetenv does. */
    def setenv(name: String, value: String): Unit =
      val linker = Linker.nativeLinker()
      val handle = linker.downcallHandle(
        linker.defaultLookup().find("setenv").orElseThrow(),
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS, ValueLayout.JAVA_INT),
      )
      Using.resource(Arena.ofConfined()): arena =>
        val set: Int = handle.invokeExact(arena.allocateFrom(name), arena.allocateFrom(value), 1)
        if set != 0 then throw IOException(s"setenv could not set $name")

    /** A restricted method: the build bakes `--enable-native-access=ALL-UNNAMED` into the manifest and
      * the run task. Returns only by throwing (SandboxLifecycle.handOver has the fallback).
      */
    def execvp(command: Vector[String]): Unit =
      val linker = Linker.nativeLinker()
      val captureLayout: StructLayout = Linker.Option.captureStateLayout()
      val errnoHandle = captureLayout.varHandle(MemoryLayout.PathElement.groupElement("errno"))
      val handle = linker.downcallHandle(
        linker.defaultLookup().find("execvp").orElseThrow(),
        FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS),
        Linker.Option.captureCallState("errno"),
      )
      Using.resource(Arena.ofConfined()): arena =>
        val file = arena.allocateFrom(command.head)
        val argv = arena.allocate(ValueLayout.ADDRESS, command.length + 1)
        command.zipWithIndex.foreach: (arg, i) =>
          argv.setAtIndex(ValueLayout.ADDRESS, i, arena.allocateFrom(arg))
        argv.setAtIndex(ValueLayout.ADDRESS, command.length, MemorySegment.NULL)
        val state = arena.allocate(captureLayout)
        // The `: Int` ascription is necessary. invokeExact is signature-polymorphic, so the expected type at
        // the call site selects the compiled method descriptor, and a mismatch with the handle's
        // (MemorySegment,MemorySegment,MemorySegment)int is a runtime WrongMethodTypeException. In bare
        // statement position the descriptor would be (...)void. The value itself is discarded: execvp returns
        // only on failure, and the captured errno below is the detail.
        val _: Int = handle.invokeExact(state, file, argv)
        val errno: Int = errnoHandle.get(state, 0L)
        throw IOException(s"execvp failed with errno $errno")
