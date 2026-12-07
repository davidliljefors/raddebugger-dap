# Builds the EASTL example with clang and links it with MSVC link.exe /NATVIS, which embeds EASTL.natvis into the PDB
# (lld-link does not). Run fetch_eastl.ps1 first. Produces build\msvc-link.exe at the repo root.
$vc = Get-ChildItem "C:\Program Files\Microsoft Visual Studio" -Recurse -Filter vcvars64.bat | Select-Object -First 1
$natvis = (Resolve-Path "$PSScriptRoot\..\build\eastl\doc\EASTL.natvis").Path
$build = "$PSScriptRoot\..\..\build"
$dep = (Resolve-Path "$PSScriptRoot\..\build").Path
$obj = "$build\dap_example_eastl_obj"
New-Item -ItemType Directory -Force $obj | Out-Null
foreach ($src in "main", "eastl_src") {
    clang++ -w -std=c++17 -g -gcodeview -O0 -I"$dep\eabase\include\Common" -I"$dep\eastl\include" -I"$dep\eastl" -c "$PSScriptRoot\$src.cpp" -o "$obj\$src.obj"
    if ($LASTEXITCODE -ne 0) { throw "compile of $src failed" }
}
& $env:ComSpec /c "call `"$($vc.FullName)`" >nul && link.exe /nologo /DEBUG /NATVIS:$natvis /OUT:$build\msvc-link.exe $obj\main.obj $obj\eastl_src.obj msvcrtd.lib"