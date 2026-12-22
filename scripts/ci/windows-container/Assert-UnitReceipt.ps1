param([Parameter(Mandatory=$true)][string]$Path)
$ErrorActionPreference = 'Stop'
[xml]$report = Get-Content -LiteralPath $Path -Raw -Encoding UTF8
$cases = $report.SelectNodes('//testcase')
$declared = 0
$nonPass = 0
foreach ($suite in $report.SelectNodes('//testsuite')) {
    $nonPass += [int]$suite.skipped
    $declared += [int]$suite.tests
    if ([int]$suite.errors -or [int]$suite.failures) { throw 'JUnit failure' }
}
if ($declared -ne $cases.Count -or $declared -lt 2660) { throw "Invalid unit count: $declared" }
if ($report.SelectNodes('//failure|//error').Count) { throw 'Failed unit case' }
foreach ($skip in $report.SelectNodes('//skipped')) {
    $case = $skip.ParentNode
    Write-Host "Non-pass: $($case.classname) $($case.name) $($skip.message)"
}
$synthetic = $report.SelectNodes("//testcase[@name='test_synthetic_leg_raises_10038' and (@classname='tests.unit.test_i167_10038_capture_synthetic' or @classname='test_i167_10038_capture_synthetic' or @classname='unit.test_i167_10038_capture_synthetic')]/skipped[@type='pytest.xfail' and @message='the synthetic leg raises WinError 10038 by design']")
if ($nonPass -ne 1 -or $synthetic.Count -ne 1 -or $report.SelectNodes('//skipped').Count -ne 1) { throw 'Expected only the strict synthetic WinError 10038 control' }
foreach ($name in 'test_default_mode_autostarts_controller_when_absent','test_the_guardrail_is_red_on_the_unpooled_base') {
    if ($report.SelectNodes("//testcase[@name='$name' and not(skipped)]").Count -ne 1) { throw "Missing unique pass: $name" }
    Write-Host "PASS $name"
}
Write-Host "pytest_total=$declared skipped=0 synthetic_xfail=1 native_exit=0"
