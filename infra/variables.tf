variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "project" {
  type    = string
  default = "aws-guardian"
}

variable "alert_email" {
  description = "Email that receives scan alerts (confirm the subscription email AWS sends). Empty to skip."
  type        = string
  default     = ""
}

variable "required_tags" {
  description = "Tags every EC2 instance must carry for cost allocation"
  type        = list(string)
  default     = ["Owner", "Environment", "CostCenter"]
}

variable "alert_min_severity" {
  description = "Lowest severity that triggers an email: HIGH, MEDIUM or LOW"
  type        = string
  default     = "MEDIUM"

  validation {
    condition     = contains(["HIGH", "MEDIUM", "LOW"], var.alert_min_severity)
    error_message = "alert_min_severity must be HIGH, MEDIUM or LOW."
  }
}

variable "schedule" {
  description = "EventBridge schedule; default is 03:30 UTC (09:00 IST) daily"
  type        = string
  default     = "cron(30 3 * * ? *)"
}
