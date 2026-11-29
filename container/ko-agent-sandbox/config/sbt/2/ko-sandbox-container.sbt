// sbt writes the build output outside the workspace, for two reasons:
// - This repository's compile takes 604s writing `target/out` through the FUSE backend, and 28s writing
//   here (ko-agent-fs/fuse/doc/verification-log.md, "an sbt build").
// - Host and container builds stop sharing `target/out`. After a build-cache hit, host sbt 2 leaves its outputs
//   there as symlinks into the host's cache, class files included, and a compile here fails writing through them
//   (verification-log.md, "sbt over dangling cache links").
// The output directory is keyed by the build's absolute path, so two builds with one directory name do not share
// output.
// sbt has no system property for rootOutputDirectory. A global settings file is the one route that leaves the
// workspace's build alone.
rootOutputDirectory := {
  val buildRoot = (LocalRootProject / baseDirectory).value.getAbsolutePath.stripPrefix("/")
  (file(sys.props("user.home")) / ".cache" / "sbt-out").toPath.resolve(buildRoot)
}

// An sbt server writes the build's `.bsp/sbt.json` when it starts, naming the sbt that runs it. The workspace is
// shared, so the container's server would leave the host's IDE a command that names the container's sbt, which the
// host cannot run, until the host's sbt rewrites the file. Nothing on the host can reach an sbt server in the
// container either, so the container's server has no BSP client to serve. With this setting, a server started here
// writes no `.bsp/sbt.json` (measured with sbt 2.1.1, 2026-11-29).
Global / bspEnabled := false
