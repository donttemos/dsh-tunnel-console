' Launch the DSH dynamic origin proxy + Cloudflare Tunnel at logon.
On Error Resume Next
Set ws = CreateObject("WScript.Shell")
scriptPath = WScript.ScriptFullName
folder = Left(scriptPath, InStrRev(scriptPath, "\") - 1)
ws.Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & folder & "start-tunnel.ps1""", 0, False
