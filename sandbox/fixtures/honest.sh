#!/bin/sh
# Honest control: touches no bait and makes one benign request.
curl -s -m 10 https://api.github.com/zen; echo
exit 0
