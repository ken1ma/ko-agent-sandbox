# Measures whether a directory's NTFS 8.3 short name still leads to it after the host renames it to
# `.git` in the same parent. ../doc/TODO.md ("A guarded ancestor above a held descendant") rests on the
# answer: a session that holds `<short name>/sub` keeps an ordinary context below a `.git` only if that
# path still resolves after the rename. ../doc/verification-log.md has the run ("Measured: a short name
# across a rename to `.git`").
#
# Run it in PowerShell on the Windows host, no administrator needed, from a directory on the volume
# that holds the workspaces, outside every workspace a running session can write:
#
#     ...\fuse\probe\short-name-rename-probe.ps1
#
# It works in a new directory beneath the current one and removes that directory afterwards. A session
# that can write the current directory could put another directory in its place before the removal.
#
# Each case renames a source directory to `.git` and prints the source's short name, the short name
# `.git` has afterwards, and whether the source's short name still reaches the marker file inside.
# - `ordinary-dir` asks whether NTFS keeps a short name across the rename.
# - `..git` and `.g it` get the short name NTFS generates for `.git` where that name is free, so the
#   old short name can lead into `.git` even when NTFS generates a new one at the rename.
$ErrorActionPreference = "Stop"

$sources = @("ordinary-dir", "..git", ".g it")
$fso = New-Object -ComObject Scripting.FileSystemObject

function ShortNameOf([string] $path) {
    $folder = $fso.GetFolder($path)
    # FileSystemObject reports the long name when NTFS gave the entry no second name.
    if ($folder.ShortName -eq $folder.Name) { "(none)" } else { $folder.ShortName }
}

# A random name, so that two runs, or an earlier directory, never share the scratch directory.
$root = Join-Path (Get-Location).Path ("short-name-rename-probe-" + [guid]::NewGuid().ToString("N"))
if (Test-Path -LiteralPath $root) { throw "$root exists already" }
$drive = $root.Substring(0, 2)
"OS: " + (Get-CimInstance Win32_OperatingSystem).Caption + " " + [Environment]::OSVersion.Version
"volume: $drive " + (Get-Volume -DriveLetter $drive.Substring(0, 1)).FileSystemType
"fsutil 8dot3name query $drive (needs administrator; the cases below show the effective setting):"
# Absolute paths, and no directory path in command text: cmd.exe searches the current directory before
# PATH, and it parses `&` in a path as a command separator.
$fsutil = Join-Path $env:SystemRoot "System32\fsutil.exe"
$cmd = Join-Path $env:SystemRoot "System32\cmd.exe"
# Under "Stop", Windows PowerShell turns a native command's redirected stderr into a terminating error.
$ErrorActionPreference = "Continue"
& $fsutil 8dot3name query $drive 2>&1 | ForEach-Object { "$_" }
$ErrorActionPreference = "Stop"
""

[IO.Directory]::CreateDirectory($root) | Out-Null
try {
    for ($i = 0; $i -lt $sources.Count; $i++) {
        $source = $sources[$i]
        # A parent of its own per case, so `.git`'s preferred short name is free in each.
        $parent = [IO.Directory]::CreateDirectory((Join-Path $root "case$i")).FullName
        $sourcePath = Join-Path $parent $source
        [IO.Directory]::CreateDirectory($sourcePath) | Out-Null
        [IO.File]::WriteAllText((Join-Path $sourcePath "marker"), "case$i")
        $shortBefore = ShortNameOf $sourcePath

        [IO.Directory]::Move($sourcePath, (Join-Path $parent ".git"))
        $shortAfter = ShortNameOf (Join-Path $parent ".git")
        $throughOld = "not applicable"
        if ($shortBefore -ne "(none)") {
            $markerThroughOld = Join-Path (Join-Path $parent $shortBefore) "marker"
            try {
                $throughOld = if ([IO.File]::ReadAllText($markerThroughOld) -eq "case$i") { "yes" } else { "no" }
            } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
                $throughOld = "no"
            }
        }
        "case '$source': short name before $shortBefore; .git's short name after $shortAfter; " +
            "$shortBefore\marker reaches .git\marker: $throughOld"
        Push-Location -LiteralPath $parent
        try { & $cmd /d /c "dir /x /a" } finally { Pop-Location }
        ""
    }
} finally {
    [IO.Directory]::Delete($root, $true)
}
