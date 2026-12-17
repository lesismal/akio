#!/bin/bash
O=$1; W=${W:-/root/m15t46}
while [ ! -f "$O/ALLDONE" ] && [ ! -f "$O/STOP" ]; do
    bash "$W/tools/driver.sh" "$O" >> "$O/driver.log" 2>&1
    sleep 1
done
