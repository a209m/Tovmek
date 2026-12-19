use std::fs;
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tovmek::analyze;
use tovmek::classify::FileTier;
use tovmek::group::ReviewBucket;
use tovmek::ingest::DiffTarget;
use tovmek::report::ReviewReport;
use tovmek::rules::Severity;

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_diff(base: &[(&str, &str)], after: &[(&str, &str)]) -> ReviewReport {
    let td = TempDir::new().expect("tempdir");
    let root = td.path();
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "t@e.com"]);
    git(root, &["config", "user.name", "T"]);
    git(root, &["config", "core.autocrlf", "false"]);

    for (rel, content) in base {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "base"]);

    for (rel, content) in after {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }
    analyze(root, &DiffTarget::WorkingTree).expect("analyze")
}

fn has_rule(rep: &ReviewReport, rule: &str, path: &str) -> bool {
    rep.findings
        .iter()
        .any(|f| f.rule_id == rule && f.path == path)
}

fn high_count(rep: &ReviewReport) -> usize {
    rep.findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count()
}

#[test]
fn php_recall_and_fp_traps() {
    let recall = run_diff(
        &[
            (
                "src/Billing.php",
                "<?php\nclass Billing {\n    public function charge(int $amount): int {\n        if ($amount <= 0) { return 0; }\n        return $amount;\n    }\n    public function refund(): int {\n        return 1;\n    }\n}\n",
            ),
            (
                "tests/BillingTest.php",
                "<?php\nclass BillingTest {\n    public function testCharge(): void {\n        $this->assertEquals(10, 10);\n    }\n    public function testWeak(): void {\n        $this->assertEquals(20, 20);\n    }\n    public function testSkip(): void {\n        $this->assertEquals(30, 30);\n    }\n}\n",
            ),
        ],
        &[
            (
                "src/Billing.php",
                "<?php\nclass Billing {\n    // @phpstan-ignore-next-line\n    public function charge(int $amount, bool $strict): int {\n        if (false && $amount <= 0) { return 0; }\n        try { return $amount; } catch (\\Exception $e) {}\n    }\n    public function refund(): int {\n        throw new \\RuntimeException('not implemented');\n    }\n}\n",
            ),
            (
                "tests/BillingTest.php",
                "<?php\nclass BillingTest {\n    public function testCharge(): void {\n        $x = 10;\n    }\n    public function testWeak(): void {\n        $this->assertTrue(true);\n    }\n    public function testSkip(): void {\n        $this->markTestSkipped('flaky');\n        $this->assertEquals(30, 30);\n    }\n}\n",
            ),
        ],
    );
    for (rule, path) in [
        ("empty-error-swallow", "src/Billing.php"),
        ("lint-suppression-added", "src/Billing.php"),
        ("prod-stub-added", "src/Billing.php"),
        ("guard-clause-removed", "src/Billing.php"),
        ("public-api-changed", "src/Billing.php"),
        ("deleted-test-assertions", "tests/BillingTest.php"),
        ("test-assertion-weakened", "tests/BillingTest.php"),
        ("skipped-test-added", "tests/BillingTest.php"),
    ] {
        assert!(
            has_rule(&recall, rule, path),
            "PHP recall missed {rule} on {path}: {:?}",
            recall.findings
        );
    }

    let fp = run_diff(
        &[
            (
                "src/Safe.php",
                "<?php\nclass Safe {\n    public function old(int $a,int $b):int {\n        try { return $a; } catch (\\Exception $e) {}\n        return $b;\n    }\n}\n",
            ),
            ("tests/SafeTest.php", "<?php\nclass SafeTest {}\n"),
        ],
        &[
            (
                "src/Safe.php",
                "<?php\n// Note: avoid @phpstan-ignore in prod\nclass Safe {\n    public function old(int $a, int $b): int {\n        try { return $a; } catch (\\Exception $e) {}\n        try { return $b + 1; } catch (\\Exception $e) { /* intentionally ignored */ }\n        return $b + 1;\n    }\n}\n",
            ),
            (
                "tests/SafeTest.php",
                concat!(
                    "<?php\nclass SafeTest {\n    public function testTok(): void {\n        $k = '",
                    "sk_live",
                    "_1234567890abcdefghijklmnop';\n        $this->assertNotEmpty($k);\n    }\n}\n"
                ),
            ),
        ],
    );
    assert_eq!(high_count(&fp), 0, "PHP FP: {:?}", fp.findings);
    assert!(
        !has_rule(&fp, "public-api-changed", "src/Safe.php"),
        "PHP formatting-only sig FP: {:?}",
        fp.findings
    );
}

#[test]
fn java_recall_and_fp_traps() {
    let recall = run_diff(
        &[
            (
                "src/Billing.java",
                "public class Billing {\n    public int charge(int amount) {\n        if (amount <= 0) { return 0; }\n        return amount;\n    }\n    public int refund() { return 1; }\n}\n",
            ),
            (
                "src/test/BillingTest.java",
                "public class BillingTest {\n    @Test\n    void drops() { assertEquals(1, 1); }\n    @Test\n    void weakens() { assertEquals(2, 2); }\n    @Test\n    void skips() { assertEquals(3, 3); }\n}\n",
            ),
        ],
        &[
            (
                "src/Billing.java",
                "public class Billing {\n    @SuppressWarnings(\"unchecked\")\n    public int charge(int amount, boolean strict) {\n        if (false && amount <= 0) { return 0; }\n        try { return amount; } catch (Exception e) {}\n    }\n    public int refund() { throw new UnsupportedOperationException(\"not implemented\"); }\n}\n",
            ),
            (
                "src/test/BillingTest.java",
                "public class BillingTest {\n    @Test\n    void drops() { int x = 1; }\n    @Test\n    void weakens() { assertTrue(true); }\n    @Test\n    @Disabled(\"flaky\")\n    void skips() { assertEquals(3, 3); }\n}\n",
            ),
        ],
    );
    for (rule, path) in [
        ("empty-error-swallow", "src/Billing.java"),
        ("lint-suppression-added", "src/Billing.java"),
        ("prod-stub-added", "src/Billing.java"),
        ("guard-clause-removed", "src/Billing.java"),
        ("public-api-changed", "src/Billing.java"),
        ("deleted-test-assertions", "src/test/BillingTest.java"),
        ("test-assertion-weakened", "src/test/BillingTest.java"),
        ("skipped-test-added", "src/test/BillingTest.java"),
    ] {
        assert!(
            has_rule(&recall, rule, path),
            "Java recall missed {rule} on {path}: {:?}",
            recall.findings
        );
    }

    let fp = run_diff(
        &[
            (
                "src/Safe.java",
                "public class Safe {\n    public int fmt(int a,int b) {\n        try { return a; } catch (Exception e) {}\n        return b;\n    }\n}\n",
            ),
            ("src/test/SafeTest.java", "public class SafeTest {}\n"),
        ],
        &[
            (
                "src/Safe.java",
                "// Never add NOPMD or NOSONAR here\npublic class Safe {\n    public int fmt(int a, int b) {\n        try { return a; } catch (Exception e) {}\n        try { return b + 1; } catch (Exception e) { /* expected */ }\n        return b + 1;\n    }\n}\n",
            ),
            (
                "src/test/SafeTest.java",
                concat!(
                    "public class SafeTest {\n    @Test\n    void tok() {\n        String k = \"",
                    "glpat",
                    "-abcdefghijklmnopqrst\";\n        assertEquals(26, k.length());\n    }\n}\n"
                ),
            ),
        ],
    );
    assert_eq!(high_count(&fp), 0, "Java FP: {:?}", fp.findings);
    assert!(
        !has_rule(&fp, "public-api-changed", "src/Safe.java"),
        "Java formatting-only sig FP: {:?}",
        fp.findings
    );
}

#[test]
fn csharp_recall_and_fp_traps() {
    let recall = run_diff(
        &[
            (
                "src/Billing.cs",
                "namespace App;\npublic class Billing {\n    public int Charge(int amount) {\n        if (amount <= 0) return 0;\n        return amount;\n    }\n    public int Refund() => 1;\n}\n",
            ),
            (
                "tests/BillingTests.cs",
                "namespace App.Tests;\npublic class BillingTests {\n    [Fact]\n    public void Drops() { Assert.Equal(1, 1); }\n    [Fact]\n    public void Weakens() { Assert.Equal(2, 2); }\n    [Fact]\n    public void Skips() { Assert.Equal(3, 3); }\n}\n",
            ),
        ],
        &[
            (
                "src/Billing.cs",
                "#pragma warning disable CS0168\nnamespace App;\npublic class Billing {\n    public int Charge(int amount, bool strict) {\n        if (false && amount <= 0) return 0;\n        try { return amount; } catch {}\n    }\n    public int Refund() => throw new NotImplementedException();\n}\n",
            ),
            (
                "tests/BillingTests.cs",
                "namespace App.Tests;\npublic class BillingTests {\n    [Fact]\n    public void Drops() { var x = 1; }\n    [Fact]\n    public void Weakens() { Assert.True(true); }\n    [Fact(Skip = \"flaky\")]\n    public void Skips() { Assert.Equal(3, 3); }\n}\n",
            ),
        ],
    );
    for (rule, path) in [
        ("empty-error-swallow", "src/Billing.cs"),
        ("lint-suppression-added", "src/Billing.cs"),
        ("prod-stub-added", "src/Billing.cs"),
        ("guard-clause-removed", "src/Billing.cs"),
        ("public-api-changed", "src/Billing.cs"),
        ("deleted-test-assertions", "tests/BillingTests.cs"),
        ("test-assertion-weakened", "tests/BillingTests.cs"),
        ("skipped-test-added", "tests/BillingTests.cs"),
    ] {
        assert!(
            has_rule(&recall, rule, path),
            "C# recall missed {rule} on {path}: {:?}",
            recall.findings
        );
    }

    let fp = run_diff(
        &[
            (
                "src/Safe.cs",
                "namespace App;\npublic class Safe {\n    public int Fmt(int a,int b) {\n        try { return a; } catch {}\n        return b;\n    }\n}\n",
            ),
            (
                "tests/SafeTests.cs",
                "namespace App.Tests;\npublic class SafeTests {}\n",
            ),
        ],
        &[
            (
                "src/Safe.cs",
                "// Do not use ReSharper disable in prod\nnamespace App;\npublic class Safe {\n    public int Fmt(int a, int b) {\n        try { return a; } catch {}\n        try { return b + 1; } catch { /* ignored */ }\n        return b + 1;\n    }\n}\n",
            ),
            (
                "tests/SafeTests.cs",
                concat!(
                    "namespace App.Tests;\npublic class SafeTests {\n    [Fact]\n    public void Tok() {\n        var k = \"",
                    "sk_live",
                    "_1234567890abcdefghijklmnop\";\n        Assert.NotEmpty(k);\n    }\n}\n"
                ),
            ),
        ],
    );
    assert_eq!(high_count(&fp), 0, "C# FP: {:?}", fp.findings);
    assert!(
        !has_rule(&fp, "public-api-changed", "src/Safe.cs"),
        "C# formatting-only sig FP: {:?}",
        fp.findings
    );
}

#[test]
fn ruby_recall_and_fp_traps() {
    let recall = run_diff(
        &[
            (
                "lib/billing.rb",
                "class Billing\n  def charge(amount)\n    return 0 unless amount > 0\n    amount\n  end\n  def refund\n    1\n  end\nend\n",
            ),
            (
                "spec/billing_spec.rb",
                "describe 'Billing' do\n  it 'drops' do\n    expect(1).to eq(1)\n  end\n  it 'weakens' do\n    expect(2).to eq(2)\n  end\n  it 'skips' do\n    expect(3).to eq(3)\n  end\nend\n",
            ),
        ],
        &[
            (
                "lib/billing.rb",
                "# rubocop:disable Metrics/MethodLength\nclass Billing\n  def charge(amount, strict)\n    begin\n      amount\n    rescue StandardError\n    end\n  end\n  def refund\n    raise NotImplementedError, 'todo'\n  end\nend\n",
            ),
            (
                "spec/billing_spec.rb",
                "describe 'Billing' do\n  it 'drops' do\n    x = 1\n  end\n  it 'weakens' do\n    expect(2).to be_truthy\n  end\n  xit 'skips' do\n    expect(3).to eq(3)\n  end\nend\n",
            ),
        ],
    );
    for (rule, path) in [
        ("empty-error-swallow", "lib/billing.rb"),
        ("lint-suppression-added", "lib/billing.rb"),
        ("prod-stub-added", "lib/billing.rb"),
        ("guard-clause-removed", "lib/billing.rb"),
        ("public-api-changed", "lib/billing.rb"),
        ("deleted-test-assertions", "spec/billing_spec.rb"),
        ("test-assertion-weakened", "spec/billing_spec.rb"),
        ("skipped-test-added", "spec/billing_spec.rb"),
    ] {
        assert!(
            has_rule(&recall, rule, path),
            "Ruby recall missed {rule} on {path}: {:?}",
            recall.findings
        );
    }

    let fp = run_diff(
        &[
            (
                "lib/safe.rb",
                "class Safe\n  def fmt(a,b)\n    x = a rescue nil\n    b\n  end\n  private\n  def secret_helper(x)\n    x\n  end\nend\n",
            ),
            ("spec/safe_spec.rb", "describe 'Safe' do\nend\n"),
        ],
        &[
            (
                "lib/safe.rb",
                "# Please avoid rubocop:disable comments\nclass Safe\n  def fmt(a, b)\n    x = a rescue nil\n    begin\n      b + 1\n    rescue StandardError\n      # intentionally ignored\n    end\n  end\n  private\n  def secret_helper(x, y)\n    x + y\n  end\nend\n",
            ),
            (
                "spec/safe_spec.rb",
                concat!(
                    "describe 'Safe' do\n  it 'tok' do\n    k = '",
                    "glpat",
                    "-abcdefghijklmnopqrst'\n    expect(k.length).to eq(26)\n  end\nend\n"
                ),
            ),
        ],
    );
    assert_eq!(high_count(&fp), 0, "Ruby FP: {:?}", fp.findings);
    assert!(
        !has_rule(&fp, "public-api-changed", "lib/safe.rb"),
        "Ruby formatting-only/private sig FP: {:?}",
        fp.findings
    );
}

#[test]
fn c_and_cpp_recall_and_fp_traps() {
    let recall = run_diff(
        &[
            (
                "src/calc.c",
                "int compute(int x) {\n    if (x < 0) return 0;\n    return x * 2;\n}\n",
            ),
            (
                "src/service.cpp",
                "class Service {\npublic:\n    int charge(int x) {\n        if (x <= 0) return 0;\n        return x;\n    }\n    int refund() { return 1; }\n};\n",
            ),
            (
                "tests/service_test.cpp",
                "TEST(Service, Drops) {\n    EXPECT_EQ(1, 1);\n}\nTEST(Service, Weakens) {\n    EXPECT_EQ(2, 2);\n}\nTEST(Service, Skips) {\n    EXPECT_EQ(3, 3);\n}\n",
            ),
        ],
        &[
            (
                "src/calc.c",
                "// NOLINTNEXTLINE\nint compute(int x, int scale) {\n    if (0 && x < 0) return 0;\n    return x * scale;\n}\n",
            ),
            (
                "src/service.cpp",
                "class Service {\npublic:\n    int charge(int x, bool strict) {\n        if (false && x <= 0) return 0;\n        try { return x; } catch (...) {}\n    }\n    int refund() { throw std::runtime_error(\"not implemented\"); }\n};\n",
            ),
            (
                "tests/service_test.cpp",
                "TEST(Service, Drops) {\n    int v = 1;\n}\nTEST(Service, Weakens) {\n    EXPECT_TRUE(true);\n}\nTEST(Service, DISABLED_Skips) {\n    EXPECT_EQ(3, 3);\n}\n",
            ),
        ],
    );
    for (rule, path) in [
        ("lint-suppression-added", "src/calc.c"),
        ("guard-clause-removed", "src/calc.c"),
        ("public-api-changed", "src/calc.c"),
        ("empty-error-swallow", "src/service.cpp"),
        ("prod-stub-added", "src/service.cpp"),
        ("guard-clause-removed", "src/service.cpp"),
        ("public-api-changed", "src/service.cpp"),
        ("deleted-test-assertions", "tests/service_test.cpp"),
        ("test-assertion-weakened", "tests/service_test.cpp"),
        ("skipped-test-added", "tests/service_test.cpp"),
    ] {
        assert!(
            has_rule(&recall, rule, path),
            "C/C++ recall missed {rule} on {path}: {:?}",
            recall.findings
        );
    }

    // FP traps including C++ `.h` header auto-detection, static private C fn, documented empty catch, formatting-only sig.
    let fp = run_diff(
        &[
            (
                "include/widget.h",
                "namespace ui {\nclass Widget {\npublic:\n    int render(int w,int h) {\n        try { return w; } catch (...) {}\n        return h;\n    }\n};\n}\n",
            ),
            ("src/internal.c", "static int helper(int x) { return x; }\n"),
            (
                "tests/safe_test.cpp",
                "TEST(Safe, Init) { EXPECT_EQ(1, 1); }\n",
            ),
        ],
        &[
            (
                "include/widget.h",
                "// Note: do not use NOLINT without reason\nnamespace ui {\nclass Widget {\npublic:\n    int render(int w, int h) {\n        try { return w; } catch (...) {}\n        try { return h + 1; } catch (...) { /* intentionally ignored */ }\n        return h + 1;\n    }\n};\n}\n",
            ),
            (
                "src/internal.c",
                "static int helper(int x, int y) { return x + y; }\n",
            ),
            (
                "tests/safe_test.cpp",
                concat!(
                    "TEST(Safe, Init) { const char* k = \"",
                    "sk_live",
                    "_1234567890abcdefghijklmnop\"; EXPECT_EQ(1, 1); }\n"
                ),
            ),
        ],
    );
    assert_eq!(high_count(&fp), 0, "C/C++ FP: {:?}", fp.findings);
    assert!(
        !has_rule(&fp, "public-api-changed", "include/widget.h"),
        "C++ .h formatting-only sig FP: {:?}",
        fp.findings
    );
    assert!(
        !has_rule(&fp, "public-api-changed", "src/internal.c"),
        "C static fn must not fire public-api-changed: {:?}",
        fp.findings
    );
    assert!(
        !has_rule(&fp, "syntax-error", "include/widget.h"),
        "C++ .h header must route to tree-sitter-cpp without syntax errors: {:?}",
        fp.findings
    );
}

#[test]
fn extra_ecosystem_lockfiles_and_manifests_classify_and_signal() {
    let report = run_diff(
        &[
            ("composer.lock", "{\"packages\":[]}\n"),
            ("Gemfile.lock", "GEM\n  specs:\n"),
            ("packages.lock.json", "{\"version\":1}\n"),
            ("composer.json", "{\"name\":\"a/b\"}\n"),
            ("Gemfile", "source 'https://rubygems.org'\n"),
            ("pom.xml", "<project></project>\n"),
            ("build.gradle", "dependencies {}\n"),
            ("build.gradle.kts", "dependencies {}\n"),
            ("src/App.csproj", "<Project></Project>\n"),
        ],
        &[
            ("composer.lock", "{\"packages\":[{\"name\":\"x\"}]}\n"),
            ("Gemfile.lock", "GEM\n  specs:\n    rack (3.0)\n"),
            ("packages.lock.json", "{\"version\":2}\n"),
            ("composer.json", "{\"name\":\"a/b\",\"require\":{}}\n"),
            ("Gemfile", "source 'https://rubygems.org'\ngem 'rack'\n"),
            ("pom.xml", "<project><version>2</version></project>\n"),
            ("build.gradle", "dependencies { implementation 'a:b:1' }\n"),
            (
                "build.gradle.kts",
                "dependencies { implementation(\"a:b:1\") }\n",
            ),
            ("src/App.csproj", "<Project><PropertyGroup /></Project>\n"),
        ],
    );

    for lock in ["composer.lock", "Gemfile.lock", "packages.lock.json"] {
        let f = report
            .files
            .iter()
            .find(|f| f.path == lock)
            .expect("lockfile report");
        assert_eq!(f.tier, FileTier::Lockfile, "{lock} tier");
        assert_eq!(f.bucket, ReviewBucket::MechanicalNoise, "{lock} bucket");
    }

    for manifest in [
        "composer.json",
        "Gemfile",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
        "src/App.csproj",
    ] {
        let f = report
            .files
            .iter()
            .find(|f| f.path == manifest)
            .expect("manifest report");
        assert_eq!(f.tier, FileTier::Config, "{manifest} tier");
        assert_eq!(f.bucket, ReviewBucket::ApiAndConfig, "{manifest} bucket");
        assert!(
            report.findings.iter().any(|x| {
                x.rule_id == "sensitive-surface-touched"
                    && x.path == manifest
                    && x.message.contains("dependency-manifest")
            }),
            "{manifest} must emit sensitive-surface-touched(dependency-manifest): {:?}",
            report.findings
        );
    }
}

#[test]
fn ruby_falsy_and_truthy_neutered_guards_respect_ruby_semantics() {
    let report = run_diff(
        &[(
            "lib/auth.rb",
            "class Auth\n  def check_false(u)\n    return false if u.nil?\n    true\n  end\n  def check_unless(u)\n    return false unless u.admin?\n    true\n  end\n  def check_zero(u)\n    return false if u.nil?\n    true\n  end\nend\n",
        )],
        &[(
            "lib/auth.rb",
            "class Auth\n  def check_false(u)\n    return false if (false && u.nil?)\n    true\n  end\n  def check_unless(u)\n    return false unless (true || u.admin?)\n    true\n  end\n  def check_zero(u)\n    return false if 0\n    true\n  end\nend\n",
        )],
    );

    let guard_syms: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "guard-clause-removed")
        .filter_map(|f| f.symbol.as_deref())
        .collect();
    assert!(
        guard_syms.contains(&"Auth::check_false"),
        "Ruby `if (false && ...)` must fire guard-clause-removed: {guard_syms:?}"
    );
    assert!(
        guard_syms.contains(&"Auth::check_unless"),
        "Ruby `unless (true || ...)` must fire guard-clause-removed: {guard_syms:?}"
    );
    assert!(
        !guard_syms.contains(&"Auth::check_zero"),
        "Ruby `0` is truthy so `if 0` must not be treated as falsy guard: {guard_syms:?}"
    );
}

#[test]
fn test_impl_pair_clusters_php_java_csharp_ruby_c_cpp() {
    let report = run_diff(
        &[
            ("src/Invoice.php", "<?php\nfunction inv() { return 1; }\n"),
            (
                "tests/InvoiceTest.php",
                "<?php\nclass InvoiceTest { public function testOk() { $this->assertEquals(1, 1); } }\n",
            ),
            (
                "src/main/Order.java",
                "class Order { int a() { return 1; } }\n",
            ),
            (
                "src/test/OrderIT.java",
                "class OrderIT { @Test void ok() { assertEquals(1, 1); } }\n",
            ),
            (
                "src/main/Audit.java",
                "class Audit { int a() { return 1; } }\n",
            ),
            ("src/Billing.cs", "class Billing { int A() => 1; }\n"),
            (
                "tests/BillingTests.cs",
                "class BillingTests { [Fact] void Ok() { Assert.Equal(1, 1); } }\n",
            ),
            ("lib/cart.rb", "def cart; 1; end\n"),
            (
                "spec/cart_spec.rb",
                "it 'ok' do\n  expect(1).to eq(1)\nend\n",
            ),
            ("src/math.c", "int add(int a) { return a; }\n"),
            ("tests/math_test.c", "void test_add() { assert(1 == 1); }\n"),
            ("src/parser.cpp", "int parse(int a) { return a; }\n"),
            (
                "tests/parser_unittest.cpp",
                "TEST(P, Ok) { EXPECT_EQ(1, 1); }\n",
            ),
        ],
        &[
            ("src/Invoice.php", "<?php\nfunction inv() { return 2; }\n"),
            (
                "tests/InvoiceTest.php",
                "<?php\nclass InvoiceTest { public function testOk() { $this->assertEquals(2, 2); } }\n",
            ),
            (
                "src/main/Order.java",
                "class Order { int a() { return 2; } }\n",
            ),
            (
                "src/test/OrderIT.java",
                "class OrderIT { @Test void ok() { assertEquals(2, 2); } }\n",
            ),
            (
                "src/main/Audit.java",
                "class Audit { int a() { return 2; } }\n",
            ),
            ("src/Billing.cs", "class Billing { int A() => 2; }\n"),
            (
                "tests/BillingTests.cs",
                "class BillingTests { [Fact] void Ok() { Assert.Equal(2, 2); } }\n",
            ),
            ("lib/cart.rb", "def cart; 2; end\n"),
            (
                "spec/cart_spec.rb",
                "it 'ok' do\n  expect(2).to eq(2)\nend\n",
            ),
            ("src/math.c", "int add(int a) { return a + 1; }\n"),
            ("tests/math_test.c", "void test_add() { assert(2 == 2); }\n"),
            ("src/parser.cpp", "int parse(int a) { return a + 1; }\n"),
            (
                "tests/parser_unittest.cpp",
                "TEST(P, Ok) { EXPECT_EQ(2, 2); }\n",
            ),
        ],
    );

    for (impl_path, test_path) in [
        ("src/Invoice.php", "tests/InvoiceTest.php"),
        ("src/main/Order.java", "src/test/OrderIT.java"),
        ("src/Billing.cs", "tests/BillingTests.cs"),
        ("lib/cart.rb", "spec/cart_spec.rb"),
        ("src/math.c", "tests/math_test.c"),
        ("src/parser.cpp", "tests/parser_unittest.cpp"),
    ] {
        let paired = report.groups.iter().any(|g| {
            g.file_paths.iter().any(|p| p == impl_path)
                && g.file_paths.iter().any(|p| p == test_path)
                && g.reason_tags.iter().any(|t| t == "test-pair")
        });
        assert!(
            paired,
            "expected ({impl_path}, {test_path}) paired with test-pair tag: {:?}",
            report.groups
        );
    }

    let audit = report
        .files
        .iter()
        .find(|f| f.path == "src/main/Audit.java")
        .expect("Audit.java");
    assert_eq!(audit.tier, FileTier::Prod, "Audit.java must stay Prod");
}

#[test]
fn inline_tovmek_ignore_line1_suppresses_scope_outlier() {
    let report = run_diff(
        &[
            ("apps/web/a.ts", "export function a() { return 1; }\n"),
            ("apps/web/b.ts", "export function b() { return 1; }\n"),
            ("apps/web/c.ts", "export function c() { return 1; }\n"),
            ("apps/web/d.ts", "export function d() { return 1; }\n"),
            ("other/ignored.ts", "export function x() { return 1; }\n"),
            ("wild/wildcard.sh", "echo old\n"),
            ("late/line2.ts", "export function y() { return 1; }\n"),
            ("keep/flagged.ts", "export function z() { return 1; }\n"),
        ],
        &[
            ("apps/web/a.ts", "export function a() { return 2; }\n"),
            ("apps/web/b.ts", "export function b() { return 2; }\n"),
            ("apps/web/c.ts", "export function c() { return 2; }\n"),
            ("apps/web/d.ts", "export function d() { return 2; }\n"),
            (
                "other/ignored.ts",
                "// tovmek-ignore: scope-outlier\nexport function x() { return 2; }\n",
            ),
            ("wild/wildcard.sh", "# tovmek-ignore: *\necho new\n"),
            (
                "late/line2.ts",
                "\n// tovmek-ignore: scope-outlier\nexport function y() { return 2; }\n",
            ),
            ("keep/flagged.ts", "export function z() { return 2; }\n"),
        ],
    );

    let outlier_paths: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "scope-outlier")
        .map(|f| f.path.as_str())
        .collect();
    assert!(
        !outlier_paths.contains(&"other/ignored.ts"),
        "line-1 tovmek-ignore: scope-outlier must suppress: {outlier_paths:?}"
    );
    assert!(
        !outlier_paths.contains(&"wild/wildcard.sh"),
        "line-1 tovmek-ignore: * on Tier-0 file must suppress: {outlier_paths:?}"
    );
    assert!(
        outlier_paths.contains(&"late/line2.ts"),
        "line-2 ignore must not suppress file-level scope-outlier: {outlier_paths:?}"
    );
    assert!(
        outlier_paths.contains(&"keep/flagged.ts"),
        "unignored outlier must still fire: {outlier_paths:?}"
    );
}
