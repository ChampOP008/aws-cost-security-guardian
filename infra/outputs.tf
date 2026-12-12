output "findings_url" {
  description = "GET this with SigV4 auth, e.g. awscurl --service execute-api <url>"
  value       = "${aws_apigatewayv2_api.http.api_endpoint}/findings"
}

output "scanner_function" {
  value = aws_lambda_function.scanner.function_name
}

output "alerts_topic_arn" {
  value = aws_sns_topic.alerts.arn
}
