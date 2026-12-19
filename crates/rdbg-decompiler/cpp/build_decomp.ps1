$ErrorActionPreference = "Stop"

$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
$cppDir = Join-Path $PSScriptRoot "ghidra_src\cpp"
$zlibDir = Join-Path $PSScriptRoot "ghidra_src\zlib"
$outDir = Join-Path $repo "decompiler"
$objDir = Join-Path $repo "target\decomp_obj"

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

$vcvars = Get-ChildItem "C:\Program Files*\Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
if (-not $vcvars) {
    throw "vcvars64.bat not found"
}

$exclude = @(
    "ghidra_arch.cc", "inject_ghidra.cc", "ghidra_translate.cc", "loadimage_ghidra.cc",
    "typegrp_ghidra.cc", "database_ghidra.cc", "ghidra_context.cc", "cpool_ghidra.cc",
    "ghidra_process.cc", "comment_ghidra.cc", "string_ghidra.cc", "signature_ghidra.cc",
    "slgh_compile.cc", "slghparse.cc", "slghscan.cc",
    "consolemain.cc", "sleighexample.cc", "test.cc", "testfunction.cc",
    "ifaceterm.cc", "ifacedecomp.cc", "interface.cc", "callgraph.cc",
    "bfd_arch.cc", "loadimage_bfd.cc", "analyzesigs.cc", "codedata.cc"
)

$ccFiles = Get-ChildItem $cppDir -Filter "*.cc" | Where-Object { $exclude -notcontains $_.Name } | Select-Object -ExpandProperty FullName
$cFiles = Get-ChildItem $zlibDir -Filter "*.c" | Select-Object -ExpandProperty FullName
$entryCc = Join-Path $PSScriptRoot "rdbg_decomp.cc"

$langDir = Join-Path $PSScriptRoot "languages"
$langNames = @("x86.ldefs", "x86-64.sla", "x86-64.pspec", "x86-64-win.cspec", "x86.sla", "x86.pspec", "x86win.cspec")
$inc = New-Object System.Text.StringBuilder
[void]$inc.AppendLine("struct EmbeddedLang { const char *name; const unsigned char *data; unsigned int size; };")
$rows = @()
$idx = 0
foreach ($n in $langNames) {
    $bytes = [System.IO.File]::ReadAllBytes((Join-Path $langDir $n))
    [void]$inc.AppendLine("static const unsigned char g_lang_$idx`[] = {")
    for ($i = 0; $i -lt $bytes.Length; $i += 256) {
        $end = [Math]::Min($i + 255, $bytes.Length - 1)
        [void]$inc.AppendLine(($bytes[$i..$end] -join ",") + ",")
    }
    [void]$inc.AppendLine("};")
    $rows += "    {`"$n`", g_lang_$idx, $($bytes.Length)}"
    $idx++
}
[void]$inc.AppendLine("static const EmbeddedLang kEmbeddedLangs[] = {")
[void]$inc.AppendLine(($rows -join ",`r`n"))
[void]$inc.AppendLine("};")
[void]$inc.AppendLine("static const unsigned int kEmbeddedLangCount = $idx;")
[System.IO.File]::WriteAllText((Join-Path $objDir "embed_langs.inc"), $inc.ToString(), [System.Text.Encoding]::ASCII)

$rspPath = Join-Path $objDir "build.rsp"
$flags = @(
    "/nologo",
    "/std:c++17",
    "/O2",
    "/EHsc",
    "/MT",
    "/D_WINDOWS",
    "/DWIN32",
    "/D_CRT_SECURE_NO_WARNINGS",
    "/DNO_GZIP",
    "/I`"$cppDir`"",
    "/I`"$zlibDir`"",
    "/I`"$objDir`"",
    "/Fo`"$objDir\\`"",
    "/Fe`"$outDir\rdbg_decomp.exe`""
) + ($cFiles | ForEach-Object { "`"$_`"" }) + ($ccFiles | ForEach-Object { "`"$_`"" }) + @("`"$entryCc`"")

Set-Content -Path $rspPath -Value ($flags -join "`r`n") -Encoding ASCII

$cmd = "`"$vcvars`" && cl.exe `@`"$rspPath`""
cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) {
    throw "cl.exe failed with exit code $LASTEXITCODE"
}
Write-Host "Built $outDir\rdbg_decomp.exe"
