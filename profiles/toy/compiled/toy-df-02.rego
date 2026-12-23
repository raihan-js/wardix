# METADATA
# title: Dockerfile declares a non-root USER
# custom:
#   id: "TOY-DF-02"
#   severity: HIGH
#   input:
#     selector:
#     - type: dockerfile
package user.dockerfile.TOY_DF_02

deny[msg] {
    stage := input.Stages[_]
    not nonroot_user(stage)
    msg := "TOY-DF-02 Dockerfile — no non-root USER instruction; add e.g. 'USER node'"
}

nonroot_user(stage) {
    cmd := stage.Commands[_]
    cmd.Cmd == "user"
    v := cmd.Value[0]
    v != "root"
    v != "0"
}
