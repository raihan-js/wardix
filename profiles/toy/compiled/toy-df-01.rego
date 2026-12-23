# METADATA
# title: Dockerfile base images are pinned to an explicit tag (not :latest)
# custom:
#   id: "TOY-DF-01"
#   severity: MEDIUM
#   input:
#     selector:
#     - type: dockerfile
package user.dockerfile.TOY_DF_01

pinned_image(value) {
    contains(value, ":")
    not endswith(value, ":latest")
}

deny[msg] {
    stage := input.Stages[_]
    cmd := stage.Commands[_]
    cmd.Cmd == "from"
    value := cmd.Value[_]
    not pinned_image(value)
    msg := sprintf("TOY-DF-01 Dockerfile:%d — base image '%s' is not pinned; use an explicit tag (not :latest)", [cmd.StartLine, value])
}
