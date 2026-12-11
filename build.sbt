scalaVersion := scala3
organization := "africa.shuwari"
startYear := Some(2026)
homepage := Some(uri("https://github.com/shuwariafrica/kufuli"))
semanticdbEnabled := true
versionScheme := Some("semver-spec")
licenses := List("MIT" -> uri("https://opensource.org/licenses/MIT"))
scmInfo := Some(
  ScmInfo(
    uri("https://github.com/shuwariafrica/kufuli"),
    "scm:git:https://github.com/shuwariafrica/kufuli.git",
    Some("scm:git:git@github.com:shuwariafrica/kufuli.git")
  )
)

initialize := {
  val _ = initialize.value
  val running = sys.props.getOrElse("java.specification.version", "0")
  val major = running.takeWhile(_.isDigit).toIntOption.getOrElse(0)
  assert(major >= 25, s"kufuli requires JDK 25 or newer (JCA ML-KEM, JEP 496); found $running.")
}

formattingSettings

KufuliBuild.fixtureSettings

def scala3 = "3.9.0"
val boilerplate: ModuleID = "africa.shuwari" %% "boilerplate" % "0.17.0"
val boilerplateEffect: ModuleID = "africa.shuwari" %% "boilerplate-effect" % "0.17.0"
val boilerplateTestkit: ModuleID = "africa.shuwari" %% "boilerplate-testkit" % "0.17.0"
val jsoniter: ModuleID = "com.github.plokhotnyuk.jsoniter-scala" %% "jsoniter-scala-core" % "2.45.0"
val worldVersion = "0.2.0-alpha.1"
val worldCore: ModuleID = "africa.shuwari" %% "world-core" % worldVersion
val worldQuantity: ModuleID = "africa.shuwari" %% "world-quantity" % worldVersion
val bouncycastle: ModuleID = "org.bouncycastle" % "bcprov-jdk18on" % "1.87"
val munit: ModuleID = "org.scalameta" %% "munit" % "1.3.6"
val `munit-cats-effect`: ModuleID = "org.typelevel" %% "munit-cats-effect" % "2.2.1"

// Every matrix row presents the same source files to its own copy of the rewriting tasks;
// causing issues with two rows rewriting one file at once. We attach a tag and limit.
val rewrite = Tags.Tag("rewrite")

Global / concurrentRestrictions += Tags.limit(rewrite, 1)

def rewriteSettings: List[Setting[?]] = List(
  // Uncached, as the `check` alias runs it: an incremental run can pass over a file whose fix an uncached run makes, and
  // `format` is then not its own fixed point.
  scalafixCaching := false,
  Compile / scalafmt := (Compile / scalafmt).tag(rewrite).value,
  Test / scalafmt := (Test / scalafmt).tag(rewrite).value,
  Compile / scalafix := (Compile / scalafix).tag(rewrite).evaluated,
  Test / scalafix := (Test / scalafix).tag(rewrite).evaluated,
  Compile / headerCreate := (Compile / headerCreate).tag(rewrite).value,
  Test / headerCreate := (Test / headerCreate).tag(rewrite).value
)

// The tag does not reach the rewriting work of scalafmt or scalafix, which runs in inner tasks it does not mark
// (sbt-scalafmt 2.6.2, ScalafmtPlugin.scala:494-498 and 545; sbt-scalafix 0.14.10, ScalafixPlugin.scala:522 and 559).
// So each file is given one writer: the first row of its matrix, in the order JVM, JS, Native, whose directories hold
// it. The checks read the same file sets, so between them the rows still check every file.
val earlierRowDirectories = taskKey[Seq[File]]("A configuration's directories that an earlier row of this matrix reads.")

def rewriteOwnership: List[Setting[?]] = List(Compile, Test).flatMap { c =>
  def owned(files: Seq[File], taken: Seq[File]): Seq[File] =
    files.filterNot(file => taken.exists(directory => file.toPath.startsWith(directory.toPath)))
  List(
    c / earlierRowDirectories := Def.uncached {
      val data = buildStructure.value.data
      val order = List("jvm", "js", "native")
      def rank(ref: ProjectRef): Int =
        (ref / virtualAxes)
          .get(data)
          .toList
          .flatten
          .collectFirst { case platform: VirtualAxis.PlatformAxis => order.indexOf(platform.directorySuffix) }
          .getOrElse(-1)
      def directories(ref: ProjectRef): Seq[File] =
        (ref / c / unmanagedSourceDirectories).get(data).toList.flatten ++
          (ref / c / unmanagedResourceDirectories).get(data).toList.flatten
      val here = thisProjectRef.value
      val matrix = projectMatrixBaseDirectory.value
      loadedBuild.value.allProjectRefs
        .map(_._1)
        .filter(ref => (ref / projectMatrixBaseDirectory).get(data).contains(matrix) && rank(ref) < rank(here))
        .flatMap(directories)
    },
    c / scalafmt / unmanagedSources := owned((c / unmanagedSources).value, (c / earlierRowDirectories).value),
    c / scalafix / unmanagedSources := owned((c / scalafix / unmanagedSources).value, (c / earlierRowDirectories).value),
    c / headerSources := Def.uncached(owned((c / headerSources).value, (c / earlierRowDirectories).value)),
    c / headerResources := Def.uncached(owned((c / headerResources).value, (c / earlierRowDirectories).value))
  )
}

val kufuli =
  projectMatrix
    .in(file("modules/core"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "Cryptography for Scala 3 over each platform's own back end: JCA, node:crypto and aws-lc")
    .settings(libraryDependencies += boilerplate)
    .jvmPlatform(Seq(scala3))
    .jsPlatform(Seq(scala3), jsSettings ++ jsNodeSourceDirs)
    .snxPlatform(
      Seq(scala3),
      NativePlatformPlugin.schemeSettings ++ NativePlatformPlugin.exportCrypto ++ NativePlatformPlugin.provisionAwsLc
    )

val `kufuli-effect` =
  projectMatrix
    .in(file("modules/effect"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "kufuli's effect tier: every operation as an Eff, selected by one import")
    .settings(libraryDependencies += boilerplateEffect)
    .jvmPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.dependsOn(kufuli.jvm(scala3)))
    .jsPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.settings(jsSettings ++ jsNodeSourceDirs).dependsOn(kufuli.js(scala3)))
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.settings(NativePlatformPlugin.schemeSettings ++ NativePlatformPlugin.provisionAwsLc).dependsOn(kufuli.snxNative(scala3))
    )

val `kufuli-jose` =
  projectMatrix
    .in(file("modules/jose"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "JOSE and COSE over kufuli: JWS, JWT, JWK and COSE keys")
    .settings(libraryDependencies ++= Seq(boilerplateEffect, jsoniter, worldCore))
    .jvmPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.dependsOn(kufuli.jvm(scala3)))
    .jsPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.settings(jsSettings).dependsOn(kufuli.js(scala3)))
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.settings(NativePlatformPlugin.schemeSettings ++ NativePlatformPlugin.provisionAwsLc).dependsOn(kufuli.snxNative(scala3))
    )

val `kufuli-password` =
  projectMatrix
    .in(file("modules/password"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "Argon2id password hashing (PHC codec, policy rehash) over kufuli")
    .settings(libraryDependencies ++= Seq(boilerplateEffect, worldQuantity))
    .jvmPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) => p.settings(libraryDependencies += bouncycastle).dependsOn(kufuli.jvm(scala3))
    )
    .jsPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) => p.settings(jsSettings ++ jsNodeSourceDirs).dependsOn(kufuli.js(scala3))
    )
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.settings(
          NativePlatformPlugin.schemeSettings ++ NativePlatformPlugin.provisionAwsLc ++
            NativePlatformPlugin.exportArgon2 ++ NativePlatformPlugin.provisionArgon2
        ).dependsOn(kufuli.snxNative(scala3))
    )

val `kufuli-x509` =
  projectMatrix
    .in(file("modules/x509"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "X.509 path validation and stapled-OCSP verification over kufuli")
    .settings(libraryDependencies += boilerplateEffect)
    .jvmPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.dependsOn(kufuli.jvm(scala3)))
    .jsPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.settings(jsSettings).dependsOn(kufuli.js(scala3)))
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.settings(NativePlatformPlugin.schemeSettings ++ NativePlatformPlugin.provisionAwsLc).dependsOn(kufuli.snxNative(scala3))
    )

// Linux only: macOS has no TPM, and Windows reaches its TPM through TBS, which this module does not bind.
val `kufuli-tpm` =
  projectMatrix
    .in(file("modules/tpm"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "A TPM 2.0 key holder for kufuli, over tpm2-tss's ESAPI")
    .settings(libraryDependencies += boilerplateEffect)
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.settings(
          NativePlatformPlugin.testLinkSettings ++ NativePlatformPlugin.provisionAwsLc ++ NativePlatformPlugin.linkTss2 ++
            NativePlatformPlugin.tpmUnitSettings ++ Seq(
              publish / skip := Def.uncached(SNX.target.value.os != OS.Linux),
              libraryDependencies += munit % Test,
              libraryDependencies += `munit-cats-effect` % Test,
              testFrameworks += new TestFramework("munit.Framework"),
              Test / test := (Test / testOnly).toTask(" *").value
            )
        ).dependsOn(kufuli.snxNative(scala3), `kufuli-effect`.snxNative(scala3))
    )

val `kufuli-testkit` =
  projectMatrix
    .in(file("modules/testkit"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publishSettings)
    .settings(description := "A seeded Random for tests that reproduce kufuli's output byte for byte")
    .jvmPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.dependsOn(kufuli.jvm(scala3)))
    .jsPlatform(Seq(scala3), Seq.empty[VirtualAxis], (p: Project) => p.settings(jsSettings).dependsOn(kufuli.js(scala3)))
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.settings(NativePlatformPlugin.schemeSettings ++ NativePlatformPlugin.provisionAwsLc).dependsOn(kufuli.snxNative(scala3))
    )

val `kufuli-tests` =
  projectMatrix
    .in(file("modules/tests"))
    .settings(compilerSettings)
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .settings(fileHeaderSettings)
    .settings(publish / skip := true)
    .settings(description := "kufuli's suites: every module on every platform")
    .settings(
      libraryDependencies += munit % Test,
      libraryDependencies += `munit-cats-effect` % Test,
      libraryDependencies += boilerplateTestkit % Test,
      libraryDependencies += jsoniter % Test,
      testFrameworks += new TestFramework("munit.Framework"),
      // sbt 2.x resolves `test` through testQuick, which skips suites whose prior run succeeded with
      // unchanged inputs - so a warm state store reports `Total 0` on a fully working suite.
      Test / test := (Test / testOnly).toTask(" *").value
    )
    .jvmPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.enablePlugins(WycheproofPlugin)
          .settings(wycheproofSettings ++ corpusSettings)
          // The key-store holder cases raise SunPKCS11's own exception, from a package the JDK does not export, so the
          // row runs in a JVM of its own that exports it.
          .settings(
            Test / fork := true,
            Test / javaOptions += "--add-exports=jdk.crypto.cryptoki/sun.security.pkcs11.wrapper=ALL-UNNAMED"
          )
          .dependsOn(
            kufuli.jvm(scala3),
            `kufuli-effect`.jvm(scala3),
            `kufuli-jose`.jvm(scala3),
            `kufuli-x509`.jvm(scala3),
            `kufuli-password`.jvm(scala3),
            `kufuli-testkit`.jvm(scala3)
          )
    )
    .jsPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.enablePlugins(WycheproofPlugin)
          .settings(jsSettings ++ jsNodeSourceDirs ++ wycheproofSettings ++ corpusSettings ++ nodeNativeTests)
          .dependsOn(
            kufuli.js(scala3),
            `kufuli-effect`.js(scala3),
            `kufuli-jose`.js(scala3),
            `kufuli-x509`.js(scala3),
            `kufuli-password`.js(scala3),
            `kufuli-testkit`.js(scala3)
          )
    )
    .snxPlatform(
      Seq(scala3),
      Seq.empty[VirtualAxis],
      (p: Project) =>
        p.enablePlugins(WycheproofPlugin)
          .settings(
            wycheproofSettings ++ corpusSettings ++ nodeNativeTests ++ NativePlatformPlugin.testLinkSettings ++ NativePlatformPlugin.provisionAwsLc ++
              NativePlatformPlugin.provisionArgon2
          )
          // The suites' C includes kufuli_pages.h as an engine's C layer does, through an include path of its own.
          .settings(SNX.includeDirs += (LocalRootProject / baseDirectory).value / "modules/core/src/main/resources/scala-native")
          .dependsOn(
            kufuli.snxNative(scala3),
            `kufuli-effect`.snxNative(scala3),
            `kufuli-jose`.snxNative(scala3),
            `kufuli-x509`.snxNative(scala3),
            `kufuli-password`.snxNative(scala3),
            `kufuli-testkit`.snxNative(scala3)
          )
    )

val `kufuli-jvm` =
  projectMatrix
    .in(file(".jvm"))
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .jvmPlatform(Seq(scala3))
    .settings(publish / skip := true)
    .aggregate(kufuli, `kufuli-effect`, `kufuli-jose`, `kufuli-password`, `kufuli-x509`, `kufuli-testkit`, `kufuli-tests`)

val `kufuli-js` =
  projectMatrix
    .in(file(".js"))
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .jsPlatform(Seq(scala3))
    .defaultAxes(VirtualAxis.js, VirtualAxis.scalaABIVersion(scala3))
    .settings(publish / skip := true)
    .aggregate(kufuli, `kufuli-effect`, `kufuli-jose`, `kufuli-password`, `kufuli-x509`, `kufuli-testkit`, `kufuli-tests`)

val `kufuli-native` =
  projectMatrix
    .in(file(".native"))
    .settings(rewriteSettings)
    .settings(rewriteOwnership)
    .snxPlatform(Seq(scala3))
    .defaultAxes(SNX.axis, VirtualAxis.scalaABIVersion(scala3))
    .settings(publish / skip := true)
    .aggregate(kufuli, `kufuli-effect`, `kufuli-jose`, `kufuli-password`, `kufuli-x509`, `kufuli-testkit`, `kufuli-tpm`, `kufuli-tests`)

def jsSettings: List[Setting[?]] = List(
  scalaJSLinkerConfig ~= { _.withModuleKind(ModuleKind.ESModule) },
  Test / scalaJSStage := (if (KufuliBuild.optimisation.value == KufuliBuild.Optimisation.Full) FullOptStage else FastOptStage)
)

def jsNodeSourceDirs: List[Setting[?]] = List(
  Compile / unmanagedSourceDirectories += (Compile / sourceDirectory).value / "scalajs-node",
  Test / unmanagedSourceDirectories += (Test / sourceDirectory).value / "scalajs-node"
)

// The cases for a public key derived from a private one, on the back ends that derive it (Node, aws-lc).
def nodeNativeTests: List[Setting[?]] = List(Test / unmanagedSourceDirectories += (Test / sourceDirectory).value / "scala-node-native")

def corpusSettings: List[Setting[?]] = List(
  Test / KufuliBuild.corpusGenerate := Def.uncached {
    val out = (Test / sourceManaged).value / "corpora"
    val root = (LocalRootProject / baseDirectory).value / "modules" / "tests" / "corpora"

    def read(dir: File, suffix: String): List[(String, String)] =
      IO.listFiles(dir)
        .filter(_.getName.endsWith(suffix))
        .sortBy(_.getName)
        .toList
        .map(f => (f.getName.stripSuffix(suffix), IO.read(f, IO.utf8)))

    def entries(pairs: List[(String, String)]): String =
      pairs.map { case (name, body) => "    (\"" + name + "\", \"\"\"" + body + "\"\"\")" }.mkString(",\n")

    val limbo = read(root / "x509-limbo" / "cases", ".json")
    val certs = read(root / "nist-pkits" / "certs", ".pem")
    val cases = IO.read(root / "nist-pkits" / "cases.json", IO.utf8)
    val source = new StringBuilder
    source.append("package kufuli.tests.corpora\n\n")
    source.append("/** Generated from modules/tests/corpora. Do not edit. */\n")
    source.append("object Vectors:\n")
    source.append("  val limboNameConstraints: List[(String, String)] = List(\n")
    source.append(entries(limbo)).append("\n  )\n")
    source.append("  val pkitsCertificates: List[(String, String)] = List(\n")
    source.append(entries(certs)).append("\n  )\n")
    source.append("  val pkitsCases: String = \"\"\"").append(cases).append("\"\"\"\n")
    val rendered = source.result()

    IO.createDirectory(out)
    val file = out / "Vectors.scala"
    if (!file.exists() || IO.read(file, IO.utf8) != rendered) IO.write(file, rendered, IO.utf8)
    Seq(file)
  },
  Test / sourceGenerators += (Test / KufuliBuild.corpusGenerate).taskValue
)

def wycheproofSettings: List[Setting[?]] = List(
  wycheproofTargetPackage := "kufuli.tests.wycheproof",
  wycheproofVectorFiles := Seq(
    "aes_gcm_test.json",
    "aes_gcm_siv_test.json",
    "aes_kwp_test.json",
    "aes_wrap_test.json",
    "chacha20_poly1305_test.json",
    "xchacha20_poly1305_test.json",
    "ecdsa_secp256r1_sha256_p1363_test.json",
    "ecdsa_secp384r1_sha384_p1363_test.json",
    "ecdsa_secp521r1_sha512_p1363_test.json",
    "ecdsa_secp256k1_sha256_p1363_test.json",
    "ed25519_test.json",
    "mldsa_44_verify_test.json",
    "mldsa_65_verify_test.json",
    "mldsa_87_verify_test.json",
    "mlkem_768_test.json",
    "mlkem_1024_test.json"
  )
)

def baseCompilerOptions = List(
  "-language:experimental.macros",
  "-language:higherKinds",
  "-language:implicitConversions",
  "-language:strictEquality",
  "-Xkind-projector",
  "-Xmax-inlines:64",
  "-unchecked",
  "-deprecation",
  "-feature",
  "-explain",
  "-Wall",
  "-Wvalue-discard",
  "-Wnonunit-statement",
  "-Wunused:all",
  "-Yrequire-targetName",
  "-Ycheck-reentrant",
  "-Ycheck-mods"
)

def compilerOptions = baseCompilerOptions ++ List(
  "-Yexplicit-nulls",
  "-Wsafe-init",
  "-Xcheck-macros",
  "-Werror"
)

// `-Wall` enables `-Wtostring-interpolated`, which fires on every interpolated non-String value -
// the shape every assertion message in the suites is built from.
def testCompilerOptions = compilerOptions.filterNot(_ == "-Wall")

// Scala.js and Scala Native link from their own IR and Java library, so only a JVM row emits class files.
def javaOutput: Def.Initialize[List[String]] = Def.setting {
  if (virtualAxes.value.contains(VirtualAxis.jvm)) List("-java-output-version:25") else Nil
}

def compilerSettings = List(
  Compile / compile / scalacOptions ++= compilerOptions ++ javaOutput.value,
  Test / compile / scalacOptions ++= testCompilerOptions ++ javaOutput.value,
  Compile / doc / scalacOptions := Nil,
  Test / doc / scalacOptions := Nil
) ++ scalafixSourceSettings

// scalafix's parser rejects the capture-checking `^` syntax outright, so the sources carrying it are
// withheld by content; `.scalafmt.conf` withholds the same set by path.
def scalafixSourceSettings = List(
  Compile / scalafix / unmanagedSources := (Compile / unmanagedSources).value.filterNot(KufuliBuild.captureChecked),
  Test / scalafix / unmanagedSources := (Test / unmanagedSources).value.filterNot(KufuliBuild.captureChecked)
)

def formattingSettings = List(
  scalafmtDetailedError := true,
  scalafmtPrintDiff := true
)

def fileHeaderSettings: List[Setting[?]] =
  List(
    headerLicense := {
      val developmentTimeline = {
        import java.time.Year
        val start = startYear.value.get
        val current: Int = Year.now.getValue
        if (start == current) s"$current" else s"$start, $current"
      }
      Some(HeaderLicense.MIT(developmentTimeline, "Ali Rashid."))
    },
    headerEmptyLine := false
  )

def publishSettings: List[Setting[?]] = List(
  packageOptions += Package.ManifestAttributes(
    "Build-Jdk" -> System.getProperty("java.version"),
    "Specification-Title" -> name.value,
    "Specification-Version" -> Keys.version.value,
    "Implementation-Title" -> name.value
  ),
  publishTo := {
    if (isSnapshot.value) Some("central-snapshots".at("https://central.sonatype.com/repository/maven-snapshots/"))
    else localStaging.value
  },
  pomIncludeRepository := (_ => false),
  publishMavenStyle := true,
  developers := List(
    Developer(
      "arashi01",
      "Ali Rashid",
      "https://github.com/arashi01",
      uri("https://github.com/arashi01")
    )
  )
)

// the release form of this gate is `KUFULI_RELEASE_GATE=true sbt suites`.
addCommandAlias(
  "suites",
  "kufuli-tests/Test/testOnly *; kufuli-testsJS/Test/testOnly *; kufuli-testsNative/Test/testOnly *"
)

addCommandAlias("format", "scalafixAll; scalafmtAll; scalafmtSbt; headerCreateAll")
addCommandAlias(
  "check",
  "scalafixAll --check; scalafmtCheckAll; scalafmtSbtCheck; headerCheckAll; checkCaptureCheckedExclusions; checkCaptureEscapes"
)
