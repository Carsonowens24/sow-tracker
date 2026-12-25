#!/bin/bash
# run.sh "<simulator name>" <path to App.app> <output folder>
NAME="$1"; APP="$2"; OUT="$3/$(echo "$1" | tr -c 'A-Za-z0-9\n' '-')"; ID=com.sowtracker.app
mkdir -p "$OUT"; LOG="$OUT/tour.log"; : > "$LOG"
RT=$(xcrun simctl list runtimes -j | python3 -c "import json,sys;r=[x for x in json.load(sys.stdin)['runtimes'] if x['isAvailable'] and x['platform']=='iOS'];print(r[-1]['identifier'])")
U=$(xcrun simctl create "tour-$$" "$NAME" "$RT") || { echo "TOUR no simulator for $NAME" | tee -a "$LOG"; exit 0; }
xcrun simctl boot "$U"; xcrun simctl bootstatus "$U" -b > /dev/null
xcrun simctl status_bar "$U" override --time 9:41 --batteryLevel 100 --cellularBars 4
xcrun simctl install "$U" "$APP"
BOX=$(xcrun simctl get_app_container "$U" com.sowtracker.app data)
for PART in 1 2 3 4; do
  [ $PART = 2 ] && xcrun simctl ui "$U" appearance dark
  P="$OUT/console-$PART.log"; : > "$P"
  xcrun simctl launch --console-pty "$U" "$ID" > "$P" 2>&1 &
  SEEN=0; END=$((SECONDS + 600)); FIN=0
  while [ $SECONDS -lt $END ] && [ $FIN = 0 ]; do
    sleep 0.5
    T=$(grep -a -o 'TOUR .*' "$P" | tr -d '\r'); C=$(printf '%s\n' "$T" | grep -c .)
    while [ $SEEN -lt $C ]; do
      SEEN=$((SEEN + 1)); L=$(printf '%s\n' "$T" | sed -n "${SEEN}p"); echo "$L" >> "$LOG"
      case "$L" in
        "TOUR SHOT "*) N=$(echo "${L#TOUR SHOT }" | tr -cd 'a-z0-9-'); sleep 0.7; xcrun simctl io "$U" screenshot --type=jpeg "$OUT/$N.jpg" > /dev/null 2>&1
          printf '%s' "$N" > "$BOX/Library/tour-ack.txt" ;;
        "TOUR NEXT"*|"TOUR DONE"*) FIN=1 ;;
      esac
    done
  done
  [ $FIN = 0 ] && { echo "TOUR part $PART never finished" >> "$LOG"; xcrun simctl io "$U" screenshot --type=jpeg "$OUT/stuck-$PART.jpg"; tail -n 40 "$P" >> "$LOG"; }
  [ $PART = 4 ] || { [ $PART = 3 ] || sleep 1; }
  xcrun simctl terminate "$U" "$ID" 2>/dev/null
  sleep 2
done
find ~/Library/Logs/DiagnosticReports "$HOME/Library/Developer/CoreSimulator/Devices/$U" -name 'App*.ips' 2>/dev/null | while read f; do echo "TOUR CRASH REPORT $f" >> "$LOG"; cp "$f" "$OUT/"; done
xcrun simctl shutdown "$U"; xcrun simctl delete "$U"
echo "=== $NAME ==="; cat "$LOG"
