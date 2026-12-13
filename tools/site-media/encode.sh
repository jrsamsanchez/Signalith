#!/usr/bin/env bash
# Copyright 2026 The Signalith authors
# SPDX-License-Identifier: Apache-2.0
#
# Turns the media kit's raw output into the files the site and docs use.
#   encode.sh shots <dir>          PNG screenshots -> site/assets/shots/<n>.webp + <n>-720.webp,
#                                  first-finding-* -> docs/assets/first-finding/*.webp
#   encode.sh clip <raw.mp4> <name> raw clip recording -> site/assets/clips/<name>.{webm,mp4,webp}
#   encode.sh tour <raw.mp4>       raw tour recording -> site/assets/video/signalith-demo-tour.mp4 + poster
# Music for clips and the tour: MUSIC=<wav> (an original CC0 track, credited in the site footer).
set -euo pipefail
cd "$(dirname "$0")/../.."
q() { ffmpeg -hide_banner -loglevel error -y "$@"; }

case "${1:-}" in
shots)
  for f in "$2"/*.png; do
    n=$(basename "$f" .png)
    if [[ $n == first-finding-* ]]; then
      q -i "$f" -c:v libwebp -quality 82 "docs/assets/first-finding/${n#first-finding-}.webp"
    else
      q -i "$f" -c:v libwebp -quality 82 "site/assets/shots/$n.webp"
      q -i "$f" -vf scale=720:-1:flags=lanczos -c:v libwebp -quality 85 "site/assets/shots/$n-720.webp"
    fi
  done ;;
clip)
  raw=$2 n=$3 d=site/assets/clips
  len=$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$raw")
  dur=$(python3 -c "print(round(float('$len')-1.0,2))")
  vf="trim=start=1,setpts=PTS-STARTPTS,scale=960:600:flags=lanczos"
  af=(-an)
  if [[ -n ${MUSIC:-} ]]; then
    fo=$(python3 -c "print(max(0,round($dur-1.6,2)))")
    af=(-i "$MUSIC" -map 0:v -map 1:a -af "atrim=0:$dur,afade=t=in:d=0.6,afade=t=out:st=$fo:d=1.6,loudnorm=I=-14" -shortest)
  fi
  q -i "$raw" "${af[@]}" -vf "$vf" -c:v libvpx-vp9 -crf 36 -b:v 0 -row-mt 1 $([[ -n ${MUSIC:-} ]] && echo -c:a libopus -b:a 96k) "$d/$n.webm"
  q -i "$raw" "${af[@]}" -vf "$vf" -c:v libx264 -crf 25 -pix_fmt yuv420p -movflags +faststart $([[ -n ${MUSIC:-} ]] && echo -c:a aac -b:a 128k) "$d/$n.mp4"
  q -sseof -1.2 -i "$raw" -frames:v 1 -vf scale=960:600:flags=lanczos -c:v libwebp -quality 80 "$d/$n.webp" ;;
tour)
  raw=$2 d=site/assets/video
  ma=(-an)
  [[ -n ${MUSIC:-} ]] && ma=(-i "$MUSIC" -map 0:v -map 1:a -c:a aac -b:a 128k -af loudnorm=I=-14 -shortest)
  q -i "$raw" "${ma[@]}" -vf scale=1280:720:flags=lanczos -c:v libx264 -crf 24 -preset slow -pix_fmt yuv420p -movflags +faststart "$d/signalith-demo-tour.mp4"
  q -ss "${POSTER_AT:-12}" -i "$raw" -frames:v 1 -vf scale=1280:720:flags=lanczos -c:v libwebp -quality 82 "$d/demo-poster.webp" ;;
*) sed -n 5,11p "$0"; exit 2 ;;
esac
