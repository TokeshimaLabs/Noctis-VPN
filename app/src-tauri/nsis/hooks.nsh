!macro NSIS_HOOK_PREUNINSTALL
  ; Preserve autostart and user-updated Xray core/geo across Tauri NSIS upgrades ($UpdateMode == 1);
  ; run full cleanup only on real uninstall.
  ${If} $UpdateMode <> 1
    ; Guard elevated uninstall against executing an untrusted binary from a user-writable folder:
    ; allow --uninstall-cleanup for unprivileged CurrentUser installs, or AllUsers installs under Program Files.
    ${If} $MultiUser.InstallMode == "CurrentUser"
      nsExec::ExecToLog '"$INSTDIR\${MAINBINARYNAME}.exe" --uninstall-cleanup'
    ${Else}
      StrLen $0 "$PROGRAMFILES64\"
      StrCpy $1 "$INSTDIR\" $0
      StrLen $2 "$PROGRAMFILES32\"
      StrCpy $3 "$INSTDIR\" $2
      ${If} $1 == "$PROGRAMFILES64\"
      ${OrIf} $3 == "$PROGRAMFILES32\"
        nsExec::ExecToLog '"$INSTDIR\${MAINBINARYNAME}.exe" --uninstall-cleanup'
      ${Else}
        ; Custom non-Program-Files AllUsers install: never execute an untrusted binary elevated,
        ; still clean up the standard HKCU\Run autostart entry safely inside NSIS.
        DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Noctis"
      ${EndIf}
    ${EndIf}
    RMDir /r "$INSTDIR\core-override"
    RMDir /r "$INSTDIR\geo-override"
  ${EndIf}
  ; Remove any leftover temporary Scheduled Task XML left by a crash so $INSTDIR removes cleanly.
  Delete "$INSTDIR\noctis-task-*.xml"
!macroend
