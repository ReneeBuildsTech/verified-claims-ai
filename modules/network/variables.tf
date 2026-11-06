variable "name_prefix" {
  description = "Prefix applied to the names of resources in this module."
  type        = string
}

variable "nat_mode" {
  description = "NAT strategy for private subnets (for example: none, single, per_az)."
  type        = string
}
