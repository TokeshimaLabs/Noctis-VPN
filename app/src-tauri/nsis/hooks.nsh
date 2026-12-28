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
      ${If} $1 == "$PROGRAMFILES64\"
        nsExec::ExecToLog '"$INSTDIR\${MAINBINARYNAME}.exe" --uninstall-cleanup'
      ${EndIf}
    ${EndIf}
    RMDir /r "$INSTDIR\core-override"
    RMDir /r "$INSTDIR\geo-override"
  ${EndIf}
  ; Remove any leftover temporary Scheduled Task XML left by a crash so $INSTDIR removes cleanly.
  Delete "$INSTDIR\noctis-task-*.xml"
!macroend
