# -*- mode: ruby -*-
# vi: set ft=ruby :

Vagrant.configure("2") do |config|
  config.vm.boot_timeout = 600
  config.vm.define "box" do |box|
                box.vm.box = "ubuntu/bionic64"
                box.vm.hostname = "coursework-box"
                box.vm.provider "virtualbox" do |virtualbox|
        virtualbox.name="coursework-box"
    end
 end
end