package agentsandbox.egress

/**
 * How a message names a document of this repository.
 *   - The launcher's messages use this object too. The launcher depends on this subproject, never the reverse, so the
 *     one prefix lives here.
 *   - ko-agent-fs's messages name no document. A ko-agent-fs message that names one needs the same prefix, as a
 *     constant that a test compares with Root.
 */
object RepositoryDocument:
  /** Prepended to a path relative to the repository root. When it is empty, a message names the path in the repository.
    * When it is the URL the documents are published under, ending in `/`, a message names the document by URL. */
  val Root = ""

  /** `path`, relative to the repository root, as a message names it. RepositoryDocumentTest checks that each literal
    * path names a file of the repository. */
  def at(path: String): String = s"$Root$path"
