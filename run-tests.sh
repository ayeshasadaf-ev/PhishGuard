#!/usr/bin/env bash
# Compile and run the Safe Browsing tests (fake Google reply, no key needed). Requires JDK 21+.
set -e
mkdir -p out test-out
javac -d out src/*.java
javac -cp out -d test-out test/SafeBrowsingTest.java
java -cp "out:test-out" SafeBrowsingTest
