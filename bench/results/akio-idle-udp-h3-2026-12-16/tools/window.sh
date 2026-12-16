#!/bin/bash
# M15-T41 window holder: restarts the resumable driver until ALLDONE or STOP.
O=$1
W=${W:-/root/m15t41}
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
    bash "$W/tools/driver.sh" "$O" >> "$O/driver.log" 2>&1
    sleep 1
done
