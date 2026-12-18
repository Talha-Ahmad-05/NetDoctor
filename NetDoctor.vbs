Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")

scriptName = fso.GetBaseName(WScript.ScriptFullName)
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)

WshShell.CurrentDirectory = scriptDir

mainPath = scriptDir & "\" & scriptName & ".py"

If Not fso.FileExists(mainPath) Then
    MsgBox "Main file not found at:" & vbCrLf & mainPath, 16, "Error"
    WScript.Quit
End If

WshShell.Run "pythonw """ & mainPath & """", 0, False