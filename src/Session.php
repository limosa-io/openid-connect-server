<?php

namespace Idaas\OpenID;

class Session implements SessionInterface
{
    private ?\DateTimeInterface $authTime;

    /**
     * @param \DateTimeInterface|null $authTime When the user logged in. Without it every authorization looks like a
     *                                          fresh login, so clients can't notice an old one (max_age, auth_time).
     */
    public function __construct(?\DateTimeInterface $authTime = null)
    {
        $this->authTime = $authTime;
    }

    public function getAuthTime()
    {
        return $this->authTime ?? new \DateTime();
    }
}
