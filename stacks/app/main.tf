module "network" {
  source = "../../modules/network"

  name_prefix = var.project
  nat_mode    = var.nat_mode
}

module "compute" {
  source = "../../modules/compute"

  name_prefix = var.project
  task_count  = var.task_count
}

module "data" {
  source = "../../modules/data"

  name_prefix = var.project
  ha_mode     = var.ha_mode
}
