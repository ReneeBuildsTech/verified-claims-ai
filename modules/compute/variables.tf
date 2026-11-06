variable "name_prefix" {
  description = "Prefix applied to the names of resources in this module."
  type        = string
}

variable "task_count" {
  description = "Number of tasks to run."
  type        = number
}
