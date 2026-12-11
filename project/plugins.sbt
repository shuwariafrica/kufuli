addSbtPlugin("africa.shuwari" % "sbt-snx" % "0.5.2")
addSbtPlugin("org.scala-js" % "sbt-scalajs" % "1.23.0")

addSbtPlugin("africa.shuwari" % "sbt-version" % "0.11.0")

addSbtPlugin("org.scalameta" % "sbt-scalafmt" % "2.6.2")
addSbtPlugin("ch.epfl.scala" % "sbt-scalafix" % "0.14.10")
addSbtPlugin("com.github.sbt" % "sbt-header" % "5.11.0")

addSbtPlugin("com.github.sbt" % "sbt-pgp" % "2.4.0")

// A source dependency on a fork until scala-js-env-playwright supports sbt 2.x upstream, kept off the
// meta-build until the browser row runs its own suite under a real WebCrypto environment. The fork's
// own build pins sbt-pgp 2.3.1, which does not load on sbt 2.1, so wiring it back in
// (`lazy val root = (project in file(".")).dependsOn(playwrightEnv)`) first needs a fork commit whose
// build does. Pinned to a commit rather than the branch because the meta-build then compiles it in
// every job, publish included.
lazy val playwrightEnv =
  RootProject(uri("https://github.com/arashi01/scala-js-env-playwright.git#e5072604316edecbb16edd09042a2e3b2156d528"))
