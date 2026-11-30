# Builds Kof98Trainer.exe with the C# compiler that ships with .NET Framework 4.x
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $csc /nologo /target:winexe /platform:x64 /optimize+ `
    /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
    "/out:$PSScriptRoot\Kof98Trainer.exe" "$PSScriptRoot\Trainer.cs"
