-- Fresh empty schema ONLY. Never run over existing tables. No imported addresses.
SET NAMES utf8mb4;
CREATE TABLE `domains` (
  `id` int(11) NOT NULL COMMENT 'PK',
  `domain_name_or_tld` text NOT NULL COMMENT 'Example: for domain.com, one entry will contain com as the domain_name_or_tld entry. Then, another table entry row will populate domain_id_parent referencing the tld entry (.com), and contain the text: domain, as the domain_name_or_tld value.',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp(),
  `domain_id_parent` int(11) DEFAULT NULL COMMENT 'References an entry in the domains table to serve as the parent domain, making this entry a subdomain-dot of the referenced domain name entry. A tld specified in the domain_name_or_tld will have a null value in this column, to indicate that there is no parent domain for a tld.'
) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `email_addresses` (
  `id` int(11) NOT NULL COMMENT 'Primary key',
  `domain_id_at` int(11) NOT NULL COMMENT 'At suffix of email address, including domain name(s) and TLD',
  `user_portion` text NOT NULL COMMENT 'Local/user portion of the email address',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Record creation timestamp',
  `expires_at` timestamp NULL DEFAULT NULL COMMENT 'Optional expiration timestamp',
  `user_portion_hash` binary(32) GENERATED ALWAYS AS (unhex(sha2(`user_portion`,256))) STORED COMMENT 'Internal SHA-256 key used to enforce full user_portion uniqueness'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Email address local-parts associated with externally managed domains';

CREATE TABLE `filters` (
  `id` int(11) NOT NULL COMMENT 'Primary key',
  `email_address_regex_match` text NOT NULL DEFAULT '/^[a-zA-Z0-9.!#$%&\'*+/=?^_{|}~-]+@a-zA-Z0-9?(?:.a-zA-Z0-9?)*$/' COMMENT 'Default matches a valid email pattern (HTML5 specification)',
  `description` text DEFAULT NULL COMMENT 'Purpose of filter entry',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Record creation timestamp',
  `sort_order` int(11) DEFAULT 0 COMMENT 'Sort order'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Reusable email-address matching expressions';

CREATE TABLE `forwarders` (
  `id` int(11) NOT NULL COMMENT 'Primary key',
  `id_email_address_from` int(11) NOT NULL COMMENT 'Source email_addresses.id',
  `id_email_address_to` int(11) NOT NULL COMMENT 'Destination email_addresses.id',
  `id_ruleset` int(11) NOT NULL COMMENT 'References ruleset.id',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Record creation timestamp',
  `expires_at` timestamp NULL DEFAULT NULL COMMENT 'Optional expiration timestamp',
  `forwarder_id_replaced_by` int(11) DEFAULT NULL COMMENT 'Successor forwarder ID; NULL means not replaced',
  `description` text NOT NULL COMMENT 'Description of the forwarding rule'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Email forwarding relationships, optional expiration, ruleset, and replacement chain';

CREATE TABLE `forwarder_import_exceptions` (
  `id` int(11) NOT NULL,
  `source_email` varchar(320) NOT NULL,
  `cpanel_action` text NOT NULL,
  `description` text NOT NULL,
  `created_at` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='cPanel entries whose destination is not an email address';

CREATE TABLE `rules` (
  `id` int(11) NOT NULL COMMENT 'Primary key',
  `comparison_type` enum('matches','does not match') NOT NULL COMMENT 'Whether the associated filter must match or must not match',
  `filter_id` int(11) NOT NULL COMMENT 'References filters.id',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Record creation timestamp'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Comparison rules that apply a match polarity to a filter';

CREATE TABLE `ruleset` (
  `id` int(11) NOT NULL COMMENT 'Primary key',
  `filter_id` int(11) NOT NULL COMMENT 'References filters.id',
  `filter_order` int(11) NOT NULL DEFAULT 0 COMMENT 'Order in which the filter is evaluated',
  `description` text NOT NULL COMMENT 'Description of this ruleset/filter assignment',
  `created_at` timestamp NOT NULL DEFAULT current_timestamp() COMMENT 'Record creation timestamp'
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci COMMENT='Ordered filter assignments referenced by forwarders';

ALTER TABLE `domains`
  ADD PRIMARY KEY (`id`);

ALTER TABLE `email_addresses`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `user_portion_domain_id_unique` (`domain_id_at`,`user_portion_hash`),
  ADD KEY `domain_id` (`domain_id_at`),
  ADD KEY `expires_at_index` (`expires_at`);

ALTER TABLE `filters`
  ADD PRIMARY KEY (`id`),
  ADD KEY `sort_order_index` (`sort_order`);

ALTER TABLE `forwarders`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `from_to_expires_unique` (`expires_at`,`id_email_address_from`,`id_email_address_to`),
  ADD KEY `id_email_address_from_index` (`id_email_address_from`),
  ADD KEY `id_email_address_to_index` (`id_email_address_to`),
  ADD KEY `id_ruleset_index` (`id_ruleset`),
  ADD KEY `forwarder_id_replaced_by_index` (`forwarder_id_replaced_by`),
  ADD KEY `expires_at_index` (`expires_at`);

ALTER TABLE `forwarder_import_exceptions`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `uq_source_email` (`source_email`);

ALTER TABLE `rules`
  ADD PRIMARY KEY (`id`),
  ADD KEY `filter_id_index` (`filter_id`);

ALTER TABLE `ruleset`
  ADD PRIMARY KEY (`id`),
  ADD KEY `filter_id_index` (`filter_id`),
  ADD KEY `filter_order_index` (`filter_order`);

ALTER TABLE `domains`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'PK';

ALTER TABLE `email_addresses`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'Primary key';

ALTER TABLE `filters`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'Primary key';

ALTER TABLE `forwarders`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'Primary key';

ALTER TABLE `forwarder_import_exceptions`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT;

ALTER TABLE `rules`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'Primary key';

ALTER TABLE `ruleset`
  MODIFY `id` int(11) NOT NULL AUTO_INCREMENT COMMENT 'Primary key';

ALTER TABLE `forwarders`
  ADD CONSTRAINT `fk_forwarders_from_address` FOREIGN KEY (`id_email_address_from`) REFERENCES `email_addresses` (`id`),
  ADD CONSTRAINT `fk_forwarders_replaced_by` FOREIGN KEY (`forwarder_id_replaced_by`) REFERENCES `forwarders` (`id`),
  ADD CONSTRAINT `fk_forwarders_ruleset` FOREIGN KEY (`id_ruleset`) REFERENCES `ruleset` (`id`),
  ADD CONSTRAINT `fk_forwarders_to_address` FOREIGN KEY (`id_email_address_to`) REFERENCES `email_addresses` (`id`);

ALTER TABLE `rules`
  ADD CONSTRAINT `fk_rules_filter` FOREIGN KEY (`filter_id`) REFERENCES `filters` (`id`);

ALTER TABLE `ruleset`
  ADD CONSTRAINT `fk_ruleset_filter` FOREIGN KEY (`filter_id`) REFERENCES `filters` (`id`);
