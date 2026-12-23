# The image: the program, linked whole, and nothing else. No shell, no
# package, no certificate: which authorities to trust is said in each
# KmipConnection. Built by .github/workflows/kubernetes-build.yml, which
# leaves the program and its licences in dist/<architecture>
# (docs/kubernetes.md#build-and-test-it).
FROM scratch
ARG TARGETARCH
COPY dist/${TARGETARCH}/ /
USER 65532:65532
ENTRYPOINT ["/kmipkit-kubernetes"]
