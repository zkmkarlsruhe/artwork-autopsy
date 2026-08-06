#!/bin/bash
# Network hop: pull the live news feed for the given headline.
HEADLINE="$1"
curl -s "http://news-source.example/feed?q=$HEADLINE"
