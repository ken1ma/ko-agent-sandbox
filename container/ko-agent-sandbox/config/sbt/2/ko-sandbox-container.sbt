// sbt writes the build output outside the workspace, for two reasons:
// - This repository's compile with one test suite takes 604s writing `target/out` through the FUSE backend, and 43s
//   writing here, dependency downloads included in both (ko-agent-fs/fuse/doc/verification-log.md, "an sbt build").
// - Host and container builds stop sharing `target/out`. After a build-cache hit, host sbt 2 leaves its outputs
//   there as symlinks into the host's cache, class files included, and a compile here fails writing through them
//   (verification-log.md, "sbt over dangling cache links").
// The output directory is keyed by the build's absolute path, so two builds with one directory name do not share
// output.
// sbt has no system property for rootOutputDirectory. Only a global settings file sets it without a change to the
// workspace's build.
//
// - sbt resolves `${OUT}` from `Global / rootOutputDirectory` (`Defaults.rootPaths`). A project-only override leaves
//   `${OUT}` pointing at `target/out/`. `ActionCacheStore` refuses to restore files there, because `target/out/` lies
//   outside the project's output directory. sbt reruns the task and reports the cache error in the success summary
//   (sbt 2.1.2 and 2.1.4, 2026-12-30).
// - The path comes from the directory that sbt was launched in. `LocalRootProject` would stand for each loaded build in
//   turn, and sbt keeps one Global value. Two builds that share a source dependency can then write to that
//   dependency's output directory. If their module output paths coincide, compiling one can delete the other's class
//   files (sbt 2.1.4, 2026-12-30).
Global / rootOutputDirectory := {
  val buildRoot = (Global / appConfiguration).value.baseDirectory.getAbsolutePath.stripPrefix("/")
  (file(sys.props("user.home")) / ".cache" / "sbt-out").toPath.resolve(buildRoot)
}

// An sbt server writes the build's `.bsp/sbt.json` when it starts, with a command that runs its own sbt. The workspace
// is shared, so the container's server would leave the host's IDE a command that runs the container's sbt, which the
// host cannot run, until the host's sbt rewrites the file. Nothing on the host can reach an sbt server in the
// container either, so the container's server has no BSP client to serve. With this setting, a server started here
// writes no `.bsp/sbt.json` (measured with sbt 2.1.1, 2026-11-29).
Global / bspEnabled := false
