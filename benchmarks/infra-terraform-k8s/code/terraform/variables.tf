variable "region" {
  type    = string
  default = "eu-central-1"
}

variable "aws_access_key" {
  type = string
}

variable "aws_secret_key" {
  type      = string
  sensitive = true
}

variable "db_password" {
  type    = string
  default = "Sup3r-Secret-DB"
}

variable "lb_arn" {
  type = string
}

variable "target_group_arn" {
  type = string
}

variable "certificate_arn" {
  type = string
}

variable "worker_ami" {
  type = string
}
