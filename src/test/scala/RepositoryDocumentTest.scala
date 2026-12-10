// A message names a repository document through RepositoryDocument.Root. The check reads the sources, which hold the
// literal paths.

package agentsandbox.launcher

import java.nio.file.{Files, Path, Paths}
import scala.jdk.CollectionConverters.*
import scala.util.Using

class RepositoryDocumentTest extends munit.FunSuite:
  private def sources(root: String): Vector[Path] =
    Using.resource(Files.walk(Paths.get(root)))(_.iterator.asScala.filter(_.toString.endsWith(".scala")).toVector)

  test("every document a message names through the prefix is a file of the repository"):
    val citation = """RepositoryDocument\.at\("([^"]+)"\)""".r
    val paths = (sources("src/main/scala") ++ sources("ko-agent-egress-proxy/app/src/main/scala"))
      .flatMap(file => citation.findAllMatchIn(Files.readString(file)).map(_.group(1)))
    assert(paths.nonEmpty, "the scan found no path")
    val missing = paths.distinct.filterNot(path => Files.isRegularFile(Paths.get(path)))
    assertEquals(missing, Vector.empty)
