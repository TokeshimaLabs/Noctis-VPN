!macro NSIS_HOOK_PREUNINSTALL
  ; Preserve autostart across Tauri NSIS upgrades ($UpdateMode == 1); run full cleanup only on real uninstall.
  ${If} $UpdateMode <> 1
    nsExec::ExecToLog '"$INSTDIR\${MAINBINARYNAME}.exe" --uninstall-cleanup'
  ${EndIf}
  ; Remove any leftover temporary Scheduled Task XML left by a crash so $INSTDIR removes cleanly.
  Delete "$INSTDIR\noctis-task-*.xml"
!macroend
