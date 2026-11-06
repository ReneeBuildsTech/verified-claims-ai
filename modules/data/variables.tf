variable "name_prefix" {
  description = "Prefix applied to the names of resources in this module."
  type        = string
}

variable "ha_mode" {
  description = "Whether to provision highly available (multi-AZ) data resources."
  type        = bool
}
