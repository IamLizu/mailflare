-- OAuth sign-in for MCP clients; see the SQLite twin 0122.
CREATE TABLE `oauth_clients` (
	`id` varchar(191) NOT NULL,
	`name` longtext NOT NULL,
	`redirect_uris` longtext NOT NULL,
	`client_uri` longtext,
	`metadata_fetched_at` bigint,
	`created_at` bigint NOT NULL,
	CONSTRAINT `oauth_clients_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE TABLE `oauth_codes` (
	`code_hash` varchar(191) NOT NULL,
	`client_id` varchar(191) NOT NULL,
	`user_id` varchar(191) NOT NULL,
	`redirect_uri` longtext NOT NULL,
	`code_challenge` longtext NOT NULL,
	`resource` longtext,
	`scopes` longtext NOT NULL,
	`mailbox_ids` longtext NOT NULL,
	`expires_at` bigint NOT NULL,
	`created_at` bigint NOT NULL,
	CONSTRAINT `oauth_codes_code_hash` PRIMARY KEY(`code_hash`)
);
--> statement-breakpoint
ALTER TABLE `oauth_codes` ADD CONSTRAINT `oauth_codes_client_id_oauth_clients_id_fk` FOREIGN KEY (`client_id`) REFERENCES `oauth_clients`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE `oauth_codes` ADD CONSTRAINT `oauth_codes_user_id_users_id_fk` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX `oauth_codes_user_idx` ON `oauth_codes` (`user_id`);
--> statement-breakpoint
CREATE TABLE `oauth_tokens` (
	`token_hash` varchar(191) NOT NULL,
	`key_id` varchar(191) NOT NULL,
	`client_id` varchar(191) NOT NULL,
	`kind` varchar(64) NOT NULL,
	`expires_at` bigint NOT NULL,
	`used_at` bigint,
	`created_at` bigint NOT NULL,
	CONSTRAINT `oauth_tokens_token_hash` PRIMARY KEY(`token_hash`)
);
--> statement-breakpoint
ALTER TABLE `oauth_tokens` ADD CONSTRAINT `oauth_tokens_key_id_api_keys_id_fk` FOREIGN KEY (`key_id`) REFERENCES `api_keys`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE `oauth_tokens` ADD CONSTRAINT `oauth_tokens_client_id_oauth_clients_id_fk` FOREIGN KEY (`client_id`) REFERENCES `oauth_clients`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX `oauth_tokens_key_idx` ON `oauth_tokens` (`key_id`);
--> statement-breakpoint
CREATE INDEX `oauth_tokens_client_idx` ON `oauth_tokens` (`client_id`);
